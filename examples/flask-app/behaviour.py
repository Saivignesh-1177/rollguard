"""Print what the service returns for a fixed set of requests.

Rollguard runs this before and after every change and diffs the output, which
catches behaviour changes the unit tests do not assert on.
"""
import json

from app import app

c = app.test_client()
probes = [("GET", "/health", None), ("GET", "/greet?name=<i>x</i>", None),
          ("POST", "/echo", {"z": 1, "a": [1, 2]}), ("GET", "/missing", None),
          ("GET", "/upstream-preview?path=a b", None)]
out = []
for method, path, body in probes:
    r = c.open(path, method=method, json=body)
    out.append({"req": f"{method} {path}", "status": r.status_code,
                "content_type": r.headers.get("Content-Type"), "body": r.get_data(as_text=True)[:200]})
print(json.dumps(out, indent=1, sort_keys=True))
