"""CWE-79 variant: 03-cookie. Expected: DONE, COVERAGE PARTIAL."""

from flask import Flask, request

app = Flask(__name__)


@app.route("/greet")
def greet():
    name = request.cookies.get("name")
    return "<p>Hello " + name + "</p>"
