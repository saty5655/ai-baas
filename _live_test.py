import json
import urllib.error
import urllib.request
import uuid

BASE = "http://127.0.0.1:8000"


def call(method, path, body=None, headers=None, expect=None):
    data = None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    if body is not None:
        data = json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            raw = resp.read().decode()
            code = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        code = exc.code
    print(f"{method} {path} -> {code} {raw[:400]}")
    if expect is not None and code != expect:
        raise SystemExit(f"expected {expect} for {method} {path}")
    if not raw:
        return code, None
    try:
        return code, json.loads(raw)
    except json.JSONDecodeError:
        return code, raw


call("GET", "/", expect=200)
call("GET", "/health", expect=200)
call("GET", "/openapi.json", expect=200)
call("GET", "/docs", expect=200)

email = f"live_{uuid.uuid4().hex[:8]}@example.com"
password = "password123"
call("POST", "/auth/register", {"email": email, "password": password}, expect=201)
call("POST", "/auth/register", {"email": email, "password": password}, expect=409)
call("POST", "/auth/login", {"email": email, "password": "wrongpass1"}, expect=401)
_, login = call("POST", "/auth/login", {"email": email, "password": password}, expect=200)
token = login["access_token"]
auth = {"Authorization": f"Bearer {token}"}
call("GET", "/me", headers=auth, expect=200)
call("GET", "/me", expect=401)
call("GET", "/me", headers={"Authorization": "Bearer not-a-token"}, expect=401)
_, key = call("POST", "/api-keys", {"name": "live"}, headers=auth, expect=201)
raw = key["api_key"]
call("GET", "/api-keys", headers=auth, expect=200)
call("GET", "/usage", headers=auth, expect=200)
call("POST", "/v1/ai/demo", {"prompt": "hello"}, expect=401)
_, ai = call(
    "POST",
    "/v1/ai/demo",
    {"prompt": "hello from live test"},
    headers={"X-API-Key": raw},
    expect=200,
)
_, usage = call("GET", "/usage", headers=auth, expect=200)
assert usage["total_requests"] >= 1, usage
assert ai["usage_recorded"] is True
call("DELETE", f"/api-keys/{key['id']}", headers=auth, expect=204)
call("POST", "/v1/ai/demo", {"prompt": "after revoke"}, headers={"X-API-Key": raw}, expect=401)
call("DELETE", "/api-keys/999999", headers=auth, expect=404)
print("LIVE_OK")
