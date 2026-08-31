"""
Test case: Flask login endpoint with SQL injection.
Based on the classic OWASP-style vulnerable login pattern.
"""
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    # VULNERABLE: user input concatenated directly into SQL string
    query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
    cursor.execute(query)

    user = cursor.fetchone()
    conn.close()

    if user:
        return {"status": "ok"}
    return {"status": "denied"}, 401
