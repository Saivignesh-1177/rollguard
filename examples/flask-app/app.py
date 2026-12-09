"""A small Flask service used as a Rollguard demo target."""
from flask import Flask, Markup, jsonify, render_template_string, request
import requests

app = Flask(__name__)

PAGE = "<h1>Hello {{ name }}</h1><p>{{ items|join(', ') }}</p>{{ footer }}"
FOOTER = Markup("<footer>demo</footer>")  # trusted, static markup


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/greet")
def greet():
    name = request.args.get("name", "world")
    return render_template_string(PAGE, name=name, items=["a", "b", "c"], footer=FOOTER)


@app.post("/echo")
def echo():
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(received=data, keys=sorted(data))


def upstream_request(base: str, path: str, token: str) -> requests.PreparedRequest:
    """Build (not send) the request this service makes to its upstream."""
    req = requests.Request("GET", base.rstrip("/") + "/" + path.lstrip("/"),
                           headers={"Authorization": f"Bearer {token}"}, params={"v": "1"})
    return req.prepare()


@app.get("/upstream-preview")
def upstream_preview():
    prepared = upstream_request("https://api.example.com", request.args.get("path", "items"), "redacted")
    return jsonify(method=prepared.method, url=prepared.url)


if __name__ == "__main__":
    app.run(port=8080)
