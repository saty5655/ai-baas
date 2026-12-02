import os
import uuid

os.environ.setdefault("JWT_SECRET", "test-secret-key-for-local-verification-only")

from fastapi.testclient import TestClient
import main

client = TestClient(main.app)
email = f"user_{uuid.uuid4().hex[:8]}@example.com"
password = "password123"

def show(label, r):
    print(label, r.status_code, r.text)

r = client.get("/")
show("HOME", r)
r = client.get("/health")
show("HEALTH", r)

r = client.post("/auth/register", json={"email": email, "password": password})
show("REGISTER", r)

r = client.post("/auth/register", json={"email": email, "password": password})
show("REGISTER DUP", r)

r = client.post("/auth/login", json={"email": email, "password": "wrongpass1"})
show("LOGIN BAD", r)

r = client.post("/auth/login", json={"email": email, "password": password})
show("LOGIN", r)
token = r.json().get("access_token")
headers = {"Authorization": f"Bearer {token}"}

r = client.get("/me", headers=headers)
show("ME", r)

r = client.get("/me")
show("ME NOAUTH", r)

r = client.post("/api-keys", json={"name": "demo"}, headers=headers)
show("CREATE KEY", r)
key = r.json()
raw = key.get("api_key")
kid = key.get("id")

r = client.get("/api-keys", headers=headers)
show("LIST KEYS", r)

r = client.get("/usage", headers=headers)
show("USAGE EMPTY", r)

r = client.post("/v1/ai/demo", json={"prompt": "hello world"})
show("AI NOKEY", r)

r = client.post("/v1/ai/demo", json={"prompt": "hello world"}, headers={"X-API-Key": raw})
show("AI", r)

r = client.get("/usage", headers=headers)
show("USAGE AFTER", r)

r = client.post("/v1/ai/demo", json={"prompt": ""}, headers={"X-API-Key": raw})
show("AI EMPTY", r)

r = client.delete(f"/api-keys/{kid}", headers=headers)
show("REVOKE", r)

r = client.post("/v1/ai/demo", json={"prompt": "hello"}, headers={"X-API-Key": raw})
show("AI REVOKED", r)

r = client.post("/auth/register", json={"email": "bad", "password": "short"})
show("BAD REG", r)
