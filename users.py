from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Lowest to highest. Each role can read its own level and everything below it.
LEVELS = ["Public", "Internal", "Confidential", "Restricted"]

ROLE_CLEARANCE = {
    "intern": LEVELS[:1],
    "employee": LEVELS[:2],
    "manager": LEVELS[:3],
    "admin": LEVELS[:4],
}

# Mock users: in a real system this would be a database or identity provider
FAKE_USERS = {
    username: {
        "username": username,
        "hashed_password": pwd_context.hash("password123"),
        "role": role,
    }
    for username, role in [
        ("carol", "intern"),
        ("bob", "employee"),
        ("dave", "manager"),
        ("admin", "admin"),
    ]
}


def get_user(username: str):
    return FAKE_USERS.get(username)


def verify_user(username: str, password: str):
    user = get_user(username)
    if not user or "\0" in password:  # bcrypt raises an error on null characters
        return None
    if not pwd_context.verify(password, user["hashed_password"]):
        return None
    return user
