"""
Test case: a small utility that lets a user "ping" a host from a web form.
"""
import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    # VULNERABLE: user-controlled string passed straight to the shell
    result = os.system("ping -c 1 " + host)
    return {"exit_code": result}
