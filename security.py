from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt

from config import SECRET_KEY

ALGORITHM = "HS256"
EXPIRE_MINUTES = 60


def create_token(username: str, role: str, session_id: str) -> str:
    payload = {
        "sub": username,
        "role": role,
        "sid": session_id,  # groups the audit records of one login. It is not a credential
        "exp": datetime.now(timezone.utc) + timedelta(minutes=EXPIRE_MINUTES),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        return None
