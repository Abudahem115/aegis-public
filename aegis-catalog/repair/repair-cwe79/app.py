"""CWE-79: a request value is returned inside the HTML response unescaped.

The repair escapes the value where the handler first holds it,
`name = html.escape(request.args.get("name"))`, and adds `import html`.
"""

from flask import Flask, request

app = Flask(__name__)


@app.route("/greet")
def greet():
    name = request.args.get("name")
    return "<p>Hello " + name + "</p>"
