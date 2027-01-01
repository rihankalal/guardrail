"""Settings in one place. Secrets come from .env, which is never committed."""
import os

from dotenv import load_dotenv

load_dotenv()

# --- Secrets ---
SECRET_KEY = os.getenv("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise RuntimeError(
        "SECRET_KEY is missing or shorter than 32 characters. "
        "Copy .env.example to .env and follow the instructions inside it."
    )
QDRANT_API_KEY = os.getenv("QDRANT_API_KEY") or None

# --- Services ---
# 127.0.0.1 and not "localhost": Windows tries IPv6 first for localhost, which can add
# about two seconds to every new connection
QDRANT_URL = os.getenv("QDRANT_URL", "http://127.0.0.1:6333")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1:8b-instruct-q4_K_M")
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./audit_log.db")

# --- Retrieval ---
COLLECTION = "real_docs"
EMBEDDING_MODEL = "all-MiniLM-L6-v2"
TOP_K_DOCS = 3
# Minimum cosine similarity. Chosen by comparing the scores of real and
# off-topic questions with all-MiniLM-L6-v2. Re-measure it if the model changes.
RELEVANCE_FLOOR = 0.20

# --- Guardrails ---
INJECTION_THRESHOLD = 0.8
GROUNDEDNESS_JUDGE = os.getenv("GROUNDEDNESS_JUDGE", "true").lower() == "true"

# Shared mailboxes are not personal data, so they stay readable.
PII_ALLOW_LIST = [
    "hr.ops@guardrailcorp.com",
    "it.support@guardrailcorp.com",
    "ethics@guardrailcorp.com",
    "security-incident@guardrailcorp.com",
]

# --- Rate limits, per minute ---
LOGIN_ATTEMPTS_PER_USERNAME = int(os.getenv("LOGIN_ATTEMPTS_PER_USERNAME", "5"))
# Catches one password tried on many usernames. It is higher because everyone who uses the
# Streamlit app shares its address.
LOGIN_ATTEMPTS_PER_ADDRESS = int(os.getenv("LOGIN_ATTEMPTS_PER_ADDRESS", "30"))
QUESTIONS_PER_USER = int(os.getenv("QUESTIONS_PER_USER", "20"))

# --- Security alerts ---
FLAG_THRESHOLD = 3
FLAG_WINDOW_MINUTES = 5
