import os
os.environ.setdefault("JWT_SECRET", "local-dev-jwt-secret-not-for-production")
import main

db = main.SessionLocal()
try:
    for u in db.query(main.User).all():
        h = u.password_hash
        print("HASH", u.email, h[:20], "len", len(h))
        try:
            ok = main.verify_password("definitely-not-the-password", h)
            print("  verify_wrong", ok)
        except Exception as exc:
            print("  VERIFY_FAIL", type(exc).__name__, exc)
finally:
    db.close()
