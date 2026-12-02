import os
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

os.environ.setdefault("JWT_SECRET", "test-secret-key-for-local-verification-only")

from fastapi.testclient import TestClient
import main

client = TestClient(main.app)
email = f"thr_{uuid.uuid4().hex[:8]}@example.com"
password = "password123"
reg = client.post("/auth/register", json={"email": email, "password": password})
assert reg.status_code == 201, reg.text
token = client.post("/auth/login", json={"email": email, "password": password}).json()["access_token"]
headers = {"Authorization": f"Bearer {token}"}
created = client.post("/api-keys", json={"name": "t"}, headers=headers)
assert created.status_code == 201, created.text
raw = created.json()["api_key"]


def hit(i):
    r = client.post("/v1/ai/demo", json={"prompt": f"p{i}"}, headers={"X-API-Key": raw})
    return i, r.status_code, r.text[:300]


errors = []
with ThreadPoolExecutor(max_workers=8) as pool:
    futs = [pool.submit(hit, i) for i in range(24)]
    for fut in as_completed(futs):
        try:
            print(fut.result())
        except Exception as exc:
            errors.append(repr(exc))
            print("EXC", repr(exc))

print("ERROR_COUNT", len(errors))
