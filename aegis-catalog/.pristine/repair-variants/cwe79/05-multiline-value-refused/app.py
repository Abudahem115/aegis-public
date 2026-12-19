"""CWE-79 variant: 05-multiline-value-refused. Expected: STOPS at step 15 (a multi-line value is not rewritten)."""

from flask import Flask, request

app = Flask(__name__)


@app.route("/greet")
def greet():
    name = request.args.get(
        "name"
    )
    return "<p>Hello " + name + "</p>"
