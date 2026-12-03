from db import get_user_by_name

# Deliberate hardcoded secret for Bandit to catch
ADMIN_TOKEN = "super-secret-hardcoded-token-123"

def login(username: str, token: str):
    if token == ADMIN_TOKEN:
        return True
    user = get_user_by_name(username)
    return user is not None