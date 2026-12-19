"""CWE-427 variant: 04-query-argument. Expected: DONE, COVERAGE PARTIAL."""

import sys

from flask import Flask, request

app = Flask(__name__)


@app.route("/plugins")
def load_plugins():
    directory = request.args.get("dir")
    sys.path.append(directory)
    return "plugins loaded"
