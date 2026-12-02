import os
os.environ.setdefault("JWT_SECRET", "test-secret-key-for-local-verification-only")
import main
from concurrent.futures import ThreadPoolExecutor

print(type(main.engine.pool).__name__)
print(main.engine.url)
print("connect_args", main.engine.dialect.create_connect_args(main.engine.url) if False else "")

def work(i):
    db = main.SessionLocal()
    try:
        n = db.execute(main.text("select 1")).scalar()
        return i, n
    finally:
        db.close()

with ThreadPoolExecutor(max_workers=10) as pool:
    for result in pool.map(work, range(30)):
        print(result)
