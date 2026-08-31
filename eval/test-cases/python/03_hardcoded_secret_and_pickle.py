"""
Test case: config module with a hardcoded admin password, and a session
loader that unpickles data coming from a cookie.
"""
import pickle
import base64

# VULNERABLE: hardcoded credential checked into source control
ADMIN_PASSWORD = "SuperSecret123!"
DB_API_KEY = "FAKE-NOT-A-REAL-SECRET-abc123xyz789"


def check_admin(password):
    return password == ADMIN_PASSWORD


def load_session(cookie_value: str):
    # VULNERABLE: unpickling attacker-controlled data can execute arbitrary code
    raw = base64.b64decode(cookie_value)
    session = pickle.loads(raw)
    return session
