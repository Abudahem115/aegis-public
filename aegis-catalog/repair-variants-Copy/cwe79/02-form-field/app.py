"""CWE-79 variant: 02-form-field. Expected: DONE, COVERAGE PARTIAL."""

import html
from flask import Flask, request

app = Flask(__name__)


@app.route("/greet", methods=["POST"])
def greet():
    name = html.escape(request.form.get("name"))
    return "<p>Hello " + name + "</p>"
