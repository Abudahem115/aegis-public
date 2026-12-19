"""CWE-79 variant: 04-decoded-then-returned. Expected: DONE, COVERAGE PARTIAL."""

import urllib.parse

from flask import Flask, request

app = Flask(__name__)


@app.route("/greet")
def greet():
    name = urllib.parse.unquote_plus(request.args.get("name"))
    return f"<p>Hello {name}</p>"
