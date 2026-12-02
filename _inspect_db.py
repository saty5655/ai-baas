import os
os.environ.setdefault("JWT_SECRET", "local-dev-jwt-secret-not-for-production")
import main

db = main.SessionLocal()
try:
    print("users", db.query(main.User).count())
    print("keys", db.query(main.APIKey).count())
    print("usage", db.query(main.APIUsage).count())
    for u in db.query(main.User).all():
        print("USER", u.id, u.email, u.created_at, type(u.created_at), bool(u.password_hash))
    for k in db.query(main.APIKey).all():
        print("KEY", k.id, k.user_id, k.name, k.is_active, k.created_at, len(k.key_hash), k.key_prefix)
    # rate limit path against every key
    for k in db.query(main.APIKey).all():
        try:
            main.enforce_rate_limit(db, k.id, "/v1/ai/demo")
            print("RATE", k.id, "ok")
        except Exception as exc:
            print("RATE", k.id, type(exc).__name__, exc)
            db.rollback()
finally:
    db.close()
