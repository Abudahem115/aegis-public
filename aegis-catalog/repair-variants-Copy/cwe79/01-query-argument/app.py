"""CWE-79 variant: 01-query-argument. Expected: DONE, COVERAGE PARTIAL."""

import html
from flask import Flask, request

app = Flask(__name__)


@app.route("/greet")
def greet():
    name = html.escape(request.args.get("name"))
    return "<p>Hello " + name + "</p>"
