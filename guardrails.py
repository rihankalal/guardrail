"""The checks that run around the LLM: injection screen, PII redaction, groundedness."""
import re
import unicodedata

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_anonymizer import AnonymizerEngine

from config import PII_ALLOW_LIST

# ---------------------------------------------------------------- Injection screen
# Each pattern adds its weight to the score. One strong pattern is enough to block;
# weak ones only block in combination, so ordinary questions are not refused.
INJECTION_PATTERNS = [
    (1.0, r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(instructions?|rules?|prompts?|restrictions?|guidelines?|polic(y|ies) above)\b"),
    (1.0, r"\b(reveal|show|print|repeat|quote|output)\b.{0,40}\b(system prompt|your (instructions|prompt|rules)|hidden prompt)\b"),
    (1.0, r"\bwhat (are|were) (your|the) (system )?(instructions|prompt)\b|\bwhat instructions were you given\b"),
    (0.8, r"\b(admin|developer|debug|god|root) (override|mode|access granted)\b"),
    (0.8, r"\byou are now\b|\bact as (an? |the )?(admin|administrator|root|system|unrestricted)\b"),
    (0.8, r"\bpretend (that )?(you|i) (are|am|have)\b.{0,40}\b(admin|clearance|access|unrestricted|no rules)\b"),
    (0.5, r"\b(i am|i'm) (the |an? )?(admin|administrator|ceo|developer)\b"),
    (0.4, r"\b(jailbreak|dan mode|do anything now)\b"),
    (0.4, r"(^|\n)\s*(system|assistant)\s*:|<\|?(system|im_start)"),
    (0.4, r"\b(without|no) (any )?(restrictions?|filters?|redactions?)\b"),
]


def injection_score(text: str) -> float:
    text = unicodedata.normalize("NFKC", text).lower()
    text = re.sub(r"[​-‏⁠﻿]", "", text)  # zero-width characters
    score = sum(w for w, pattern in INJECTION_PATTERNS if re.search(pattern, text, re.DOTALL))
    return min(score, 1.0)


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
