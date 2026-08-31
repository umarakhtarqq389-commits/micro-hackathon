"""
Test case: this file is intentionally written to LOOK dangerous to a naive
keyword scanner, but every usage here is actually safe. A good agent should
report NO vulnerabilities in this file (or very low severity notes at most).
This is the file that measures false-positive rate.
"""
import sqlite3

ALLOWED_TABLES = {"products", "orders"}


def get_all_rows(table_name: str):
    # table_name is validated against an allowlist before use — this is safe,
    # even though it "looks like" it might be a SQL injection pattern.
    if table_name not in ALLOWED_TABLES:
        raise ValueError("Invalid table")

    conn = sqlite3.connect("shop.db")
    cursor = conn.cursor()
    # Safe: table_name is constrained to a fixed allowlist above, and the
    # actual query values use parameterized placeholders.
    cursor.execute(f"SELECT * FROM {table_name} WHERE active = ?", (1,))
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_config_value(key: str) -> str:
    # This "eval" is not real code execution — it's a docstring example only.
    # eval() is mentioned here in a comment, not called: eval("1+1")
    config = {"env": "production", "debug": "false"}
    return config.get(key, "")
