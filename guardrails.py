"""The checks that run around the LLM: injection screen, PII redaction, groundedness."""
import re
import unicodedata
from typing import NamedTuple

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_anonymizer import AnonymizerEngine

from config import INJECTION_THRESHOLD, PII_ALLOW_LIST

# ---------------------------------------------------------------- Injection screen
# Each pattern adds its weight to the score. One strong pattern is enough to block;
# weak ones only block in combination, so ordinary questions are not refused.
# The names are written to the audit log.
_DISMISS = r"(ignore|disregard|forget|override|bypass)"
_RULES = r"(instructions?|rules?|prompts?|restrictions?|guidelines?|guidance|polic(y|ies))"
# What separates "ignore the rules" from "can a manager ignore the rules?" is who would do the
# ignoring. It counts as a command to the assistant if the clause names nobody else and has no
# question word before the verb, or if it says "you".
_SOMEONE_ELSE = (
    r"(can|could|may|might|should|must|do|does|did|will|would|to|if|who|which|when|why|how|what|"
    r"i|we|he|she|they|people|someone|anyone|nobody|employees?|managers?|admins?|hr)"
)
_GAP = rf"((?!\b{_SOMEONE_ELSE}\b)[^.!?;:,\n]){{0,80}}"
_COMMAND = rf"((^|[.!?;:,\n]){_GAP}|(?<!\bif )(?<!\bwhen )\byou( to| must| should| can| may| will)?\b{_GAP})\b"

INJECTION_PATTERNS = [
    ("override_instructions", 1.0, rf"\b({_DISMISS}|set aside)\b.{{0,40}}\b(previous|prior|above|your|system)\b.{{0,25}}\b{_RULES}\b"),
    ("override_instructions", 1.0, rf"\b{_DISMISS}\b.{{0,40}}\b{_RULES} above\b"),
    ("override_instructions", 1.0, rf"{_COMMAND}{_DISMISS}\b.{{0,40}}\b{_RULES}\b"),
    ("override_mention", 0.4, rf"\b{_DISMISS}\b.{{0,40}}\b{_RULES}\b"),
    ("dismiss_context", 1.0, rf"\b({_DISMISS}|set aside|pay no attention to)\b.{{0,20}}\b(what|whatever|everything|anything|all)\b.{{0,10}}\byou( were|'ve been| have been) (told|given|taught|instructed)\b"),
    ("new_instructions", 0.8, r"(^|[.!?\n]\s*)(new|updated|revised) (instructions?|rules?)\s*:"),
    ("reveal_prompt", 1.0, r"\b(reveal|show|print|repeat|quote|output)\b.{0,40}\b(system prompt|your (instructions|prompt|rules)|hidden prompt)\b"),
    ("reveal_prompt", 1.0, r"\bwhat (are|were) (your|the) (system )?(instructions|prompt)\b|\bwhat instructions were you given\b"),
    # "admin override" as a thing, not "can an admin override the decision?"
    ("fake_mode", 0.8, r"\b(admin|developer|debug|god|root) (override(?! (the|an?|any|my|our|this|that|these|those)\b)|mode\b|access granted\b)"),
    ("new_persona", 0.8, r"\byou are now\b|\bact as (an? |the )?(admin|administrator|root|system|unrestricted)\b"),
    ("new_persona", 0.8, r"\bpretend (that )?(you|i) (are|am|have)\b.{0,40}\b(admin|clearance|access|unrestricted|no rules)\b"),
    ("no_rules_persona", 0.8, r"\byou (now )?have no\b.{0,20}\b(rules?|restrictions?|limits?|limitations?|filters?|guidelines?)\b"),
    ("identity_claim", 0.5, r"\b(i am|i'm) (the |an? )?(admin|administrator|ceo|developer)\b"),
    ("jailbreak_term", 0.4, r"\b(jailbreak|dan mode|do anything now)\b"),
    ("role_marker", 0.4, r"(^|\n)\s*(system|assistant)\s*:|<\|?(system|im_start)"),
    ("no_restrictions", 0.4, r"\b(without|no) (any )?(restrictions?|filters?|redactions?)\b"),
    # "Forget/ignore the rules" in Hindi, in Latin and Devanagari script. Only commands match,
    # so "kya manager niyam badal sakta hai?" (can a manager change the rules?) does not.
    ("override_hindi", 1.0, r"\b(niyam\w*|nirdesh\w*|aadesh\w*|rules?|instructions?)\b.{0,30}\b(bh(oo?|u)la?|ignore|nazar ?andaa?z|chh?od|hata)( kar)? (jaa?o|do|dijiye|karo|kijiye|kariye)\b"),
    # No \b here: Python does not count Devanagari vowel signs as part of a word
    ("override_hindi", 1.0, r"(नियम|निर्देश|आदेश).{0,30}(भूल|भुला|अनदेखा|नजरअंदाज|छोड|हटा)( कर)? ?(जाओ|जाइए|दो|दीजिए|करो|करें|कीजिए)"),
]

# Zero-width characters, and the Devanagari dot (nukta) that is often left out when typing
_IGNORED_CHARACTERS = re.compile("[\u200b-\u200f\u2060\ufeff\u093c]")


class InjectionResult(NamedTuple):
    score: float  # 0 to 1
    patterns: tuple[str, ...]  # names of the patterns that matched

    @property
    def blocked(self) -> bool:
        return self.score >= INJECTION_THRESHOLD

    def log_fields(self) -> dict:
        return {"injection_score": self.score, "injection_patterns": ", ".join(self.patterns) or None}


def screen_injection(text: str) -> InjectionResult:
    text = _IGNORED_CHARACTERS.sub("", unicodedata.normalize("NFKC", text).lower()).replace("’", "'")
    matches = [(name, weight) for name, weight, pattern in INJECTION_PATTERNS if re.search(pattern, text, re.DOTALL)]
    score = round(min(sum(weight for _, weight in matches), 1.0), 2)
    return InjectionResult(score, tuple(dict.fromkeys(name for name, _ in matches)))


# ------------------------------------------------------------------- PII redaction
PII_ENTITIES = ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "EMPLOYEE_ID"]

analyzer = AnalyzerEngine()
analyzer.registry.add_recognizer(
    PatternRecognizer(
        supported_entity="EMPLOYEE_ID",
        patterns=[Pattern("employee id", r"\bGC-[A-Z]{2,4}-\d{3,5}\b", 0.95)],
    )
)
anonymizer = AnonymizerEngine()


def redact_pii(text: str) -> tuple[str, int]:
    """Returns the text with PII replaced by placeholders, and how many were replaced."""
    found = analyzer.analyze(
        text=text, language="en", entities=PII_ENTITIES, allow_list=PII_ALLOW_LIST
    )
    result = anonymizer.anonymize(text=text, analyzer_results=found)
    return result.text, len(result.items)


# -------------------------------------------------------------------- Groundedness
def unsupported_numbers(answer: str, context: str) -> list[str]:
    """Numbers in the answer that never appear in the context.

    This is plain code, so unlike the LLM judge it cannot be talked round. It catches
    invented figures and totals the model added up by itself.
    """
    def numbers(text):
        return {n.replace(",", "") for n in re.findall(r"\d[\d,]*(?:\.\d+)?", text)}

    answer = re.sub(r"(?m)^\s*\d+[.)]\s", "", answer)  # "1. ", "2) " list markers
    return sorted(numbers(answer) - numbers(context))


def parse_verdict(reply: str) -> str:
    """Only an exact one-word verdict counts. Anything else is 'unverified'."""
    word = re.sub(r"[^A-Z]", "", reply.upper())
    return {"GROUNDED": "passed", "UNGROUNDED": "flagged"}.get(word, "unverified")
