import os
os.environ.setdefault("JWT_SECRET", "local-dev-jwt-secret-not-for-production")
import main

KEEP = {"test@gmail.com", "satyam@gmail.com"}
db = main.SessionLocal()
try:
    print("KEY1 USAGE")
    rows = (
        db.query(main.APIUsage)
        .filter(main.APIUsage.api_key_id == 1)
        .order_by(main.APIUsage.id.desc())
        .limit(5)
        .all()
    )
    for row in rows:
        print(row.id, row.endpoint, row.created_at)

    mine = db.query(main.User).filter(~main.User.email.in_(KEEP)).all()
    ids = [u.id for u in mine]
    print("DELETE USERS", [(u.id, u.email) for u in mine])
    if ids:
        key_ids = [k.id for k in db.query(main.APIKey).filter(main.APIKey.user_id.in_(ids)).all()]
        if key_ids:
            db.query(main.APIUsage).filter(main.APIUsage.api_key_id.in_(key_ids)).delete(synchronize_session=False)
            db.query(main.APIKey).filter(main.APIKey.id.in_(key_ids)).delete(synchronize_session=False)
        db.query(main.User).filter(main.User.id.in_(ids)).delete(synchronize_session=False)

    # The inspect script recorded one extra call against the original key.
    extra = (
        db.query(main.APIUsage)
        .filter(main.APIUsage.api_key_id == 1, main.APIUsage.endpoint == "/v1/ai/demo")
        .order_by(main.APIUsage.id.desc())
        .first()
    )
    if extra and str(extra.created_at).startswith("2026-11-29"):
        print("DELETE EXTRA USAGE", extra.id, extra.created_at)
        db.delete(extra)

    db.commit()
    print("LEFT USERS", db.query(main.User).count(), "KEYS", db.query(main.APIKey).count(), "USAGE", db.query(main.APIUsage).count())
finally:
    db.close()
