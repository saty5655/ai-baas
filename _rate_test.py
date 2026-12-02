import os
import uuid

os.environ["JWT_SECRET"] = "local-dev-jwt-secret-not-for-production"
os.environ["RATE_LIMIT_REQUESTS"] = "2"

from fastapi.testclient import TestClient
import importlib
import main
importlib.reload(main)

client = TestClient(main.app)
email = f"rate_{uuid.uuid4().hex[:8]}@example.com"
reg = client.post("/auth/register", json={"email": email, "password": "password123"})
assert reg.status_code == 201, reg.text
token = client.post("/auth/login", json={"email": email, "password": "password123"}).json()["access_token"]
key = client.post("/api-keys", json={"name": "r"}, headers={"Authorization": f"Bearer {token}"}).json()["api_key"]
codes = []
for i in range(4):
    r = client.post("/v1/ai/demo", json={"prompt": f"n{i}"}, headers={"X-API-Key": key})
    codes.append(r.status_code)
    print(i, r.status_code, r.text[:180], r.headers.get("retry-after"))
print("CODES", codes)
if codes[:2] != [200, 200] or codes[2] != 429:
    raise SystemExit("rate limit failed")
print("RATE_OK")
