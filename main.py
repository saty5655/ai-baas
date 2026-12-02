
import os
import secrets
import hashlib
import threading
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from fastapi import (
    FastAPI, Depends, HTTPException, Header,
    Request, status
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import (
    create_engine, Column, Integer, String,
    Boolean, DateTime, ForeignKey, func, event, text
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import declarative_base, sessionmaker, Session, relationship
from jose import jwt, JWTError
from passlib.context import CryptContext


# =====================================================
# CONFIGURATION
# =====================================================

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./ai_baas.db")

JWT_SECRET = os.getenv("JWT_SECRET")

if not JWT_SECRET:
    JWT_SECRET = secrets.token_urlsafe(48)
    print("WARNING: Temporary JWT secret generated. Set JWT_SECRET in production.")

JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))

RATE_LIMIT_REQUESTS = int(os.getenv("RATE_LIMIT_REQUESTS", "100"))
RATE_LIMIT_WINDOW_SECONDS = int(
    os.getenv("RATE_LIMIT_WINDOW_SECONDS", "3600")
)

# =====================================================
# DATABASE
# =====================================================

_is_sqlite = DATABASE_URL.startswith("sqlite")
_engine_kwargs = {"pool_pre_ping": True}
if _is_sqlite:
    _engine_kwargs["connect_args"] = {
        "check_same_thread": False,
        "timeout": 15,
    }

engine = create_engine(DATABASE_URL, **_engine_kwargs)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def utcnow():
    return datetime.now(timezone.utc)


# =====================================================
# DATABASE MODELS
# =====================================================

class User(Base):

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)

    email = Column(
        String(320),
        unique=True,
        index=True,
        nullable=False
    )

    password_hash = Column(String(255), nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        default=utcnow
    )

    api_keys = relationship(
        "APIKey",
        back_populates="user",
        cascade="all, delete-orphan"
    )


class APIKey(Base):

    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True
    )

    name = Column(String(100), nullable=False)

    key_prefix = Column(String(16), nullable=False)

    key_hash = Column(
        String(64),
        unique=True,
        index=True,
        nullable=False
    )

    is_active = Column(Boolean, default=True)

    created_at = Column(
        DateTime(timezone=True),
        default=utcnow
    )

    user = relationship(
        "User",
        back_populates="api_keys"
    )

    usage = relationship(
        "APIUsage",
        back_populates="api_key",
        cascade="all, delete-orphan"
    )


class APIUsage(Base):

    __tablename__ = "api_usage"

    id = Column(Integer, primary_key=True, index=True)

    api_key_id = Column(
        Integer,
        ForeignKey("api_keys.id", ondelete="CASCADE"),
        index=True
    )

    endpoint = Column(String(255), nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        default=utcnow,
        index=True
    )

    api_key = relationship(
        "APIKey",
        back_populates="usage"
    )


Base.metadata.create_all(bind=engine)


# =====================================================
# PYDANTIC SCHEMAS
# =====================================================

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class APIKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class AIRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=10000)


# =====================================================
# PASSWORD SECURITY
# =====================================================

pwd_context = CryptContext(
    schemes=["bcrypt_sha256", "bcrypt"],
    deprecated="auto"
)


def hash_password(password: str):
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str):
    return pwd_context.verify(password, hashed)


# =====================================================
# JWT AUTHENTICATION
# =====================================================

security = HTTPBearer(auto_error=False)


def create_access_token(user_id: int):

    now = utcnow()

    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXPIRE_MINUTES)
    }

    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):

    if not credentials:
        raise HTTPException(
            status_code=401,
            detail="Bearer token required"
        )

    try:
        token = credentials.credentials

        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        user_id = int(payload["sub"])

    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

    except (ValueError, KeyError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Invalid token payload"
        )

    user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="User not found"
        )

    return user


# =====================================================
# API KEY SECURITY
# =====================================================

def generate_api_key():

    return "baas_" + secrets.token_urlsafe(32)


def hash_api_key(api_key: str):

    return hashlib.sha256(
        api_key.encode("utf-8")
    ).hexdigest()


def get_current_api_key(
    x_api_key: str = Header(
        default=None,
        alias="X-API-Key"
    ),
    db: Session = Depends(get_db)
):

    if not x_api_key:
        raise HTTPException(
            status_code=401,
            detail="API key required"
        )

    key_hash = hash_api_key(x_api_key)

    api_key = db.query(APIKey).filter(
        APIKey.key_hash == key_hash,
        APIKey.is_active.is_(True)
    ).first()

    if not api_key:
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked API key"
        )

    return api_key


# =====================================================
# RATE LIMITING
# =====================================================


_rate_limit_locks_guard = threading.Lock()
_rate_limit_locks: dict[int, threading.Lock] = {}


def _get_rate_limit_lock(api_key_id: int) -> threading.Lock:
    with _rate_limit_locks_guard:
        lock = _rate_limit_locks.get(api_key_id)
        if lock is None:
            lock = threading.Lock()
            _rate_limit_locks[api_key_id] = lock
        return lock


def enforce_rate_limit(db, api_key_id, endpoint):

    cutoff = utcnow() - timedelta(
        seconds=RATE_LIMIT_WINDOW_SECONDS
    )
    lock = _get_rate_limit_lock(api_key_id)

    with lock:
        try:
            # End any prior read-only snapshot (e.g., from get_current_api_key)
            # so SQLite sees usage rows committed by concurrent threads.
            if db.in_transaction() and not (db.new or db.dirty or db.deleted):
                db.commit()

            # Count requests made by this API key
            # within the configured sliding window.

            request_count = db.query(
                func.count(APIUsage.id)
            ).filter(
                APIUsage.api_key_id == api_key_id,
                APIUsage.created_at > cutoff
            ).scalar() or 0

            # Check whether the rate limit is exceeded.

            if request_count >= RATE_LIMIT_REQUESTS:

                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded",
                    headers={
                        "Retry-After": str(
                            RATE_LIMIT_WINDOW_SECONDS
                        )
                    }
                )

            # Record the accepted request.

            usage = APIUsage(
                api_key_id=api_key_id,
                endpoint=endpoint
            )

            db.add(usage)
            db.commit()

        except HTTPException:
            raise

        except Exception:
            db.rollback()
            raise



# =====================================================
# FASTAPI APPLICATION
# =====================================================

app = FastAPI(
    title="AI Backend as a Service",
    description="Authenticated and rate-limited AI API platform",
    version="1.0.0"
)


@app.get("/")
def home():

    return {
        "message": "Welcome to AI Backend as a Service",
        "status": "running"
    }


@app.get("/health")
def health():

    return {"status": "ok"}


# =====================================================
# USER REGISTRATION
# =====================================================

@app.post("/auth/register", status_code=201)
def register(
    payload: RegisterRequest,
    db: Session = Depends(get_db)
):

    email = payload.email.lower()

    existing_user = db.query(User).filter(
        func.lower(User.email) == email
    ).first()

    if existing_user:

        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    user = User(
        email=email,
        password_hash=hash_password(payload.password)
    )

    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    return {
        "message": "User registered successfully"
    }


# =====================================================
# USER LOGIN
# =====================================================

@app.post("/auth/login")
def login(
    payload: LoginRequest,
    db: Session = Depends(get_db)
):

    user = db.query(User).filter(
        func.lower(User.email) == payload.email.lower()
    ).first()

    if not user or not verify_password(
        payload.password,
        user.password_hash
    ):

        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password"
        )

    token = create_access_token(user.id)

    return {
        "access_token": token,
        "token_type": "bearer"
    }


# =====================================================
# CURRENT USER
# =====================================================

@app.get("/me")
def get_me(
    user: User = Depends(get_current_user)
):

    return {
        "id": user.id,
        "email": user.email,
        "created_at": user.created_at
    }


# =====================================================
# CREATE API KEY
# =====================================================

@app.post("/api-keys", status_code=201)
def create_api_key(
    payload: APIKeyRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    raw_key = generate_api_key()

    api_key = APIKey(
        user_id=user.id,
        name=payload.name,
        key_prefix=raw_key[:12],
        key_hash=hash_api_key(raw_key)
    )

    db.add(api_key)
    db.commit()
    db.refresh(api_key)

    # Raw key is returned only once.
    # Only its hash is stored in PostgreSQL.

    return {
        "id": api_key.id,
        "name": api_key.name,
        "api_key": raw_key,
        "key_prefix": api_key.key_prefix,
        "created_at": api_key.created_at
    }


# =====================================================
# LIST API KEYS
# =====================================================

@app.get("/api-keys")
def list_api_keys(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    keys = db.query(APIKey).filter(
        APIKey.user_id == user.id
    ).order_by(
        APIKey.created_at.desc()
    ).all()

    return [
        {
            "id": key.id,
            "name": key.name,
            "key_prefix": key.key_prefix,
            "is_active": key.is_active,
            "created_at": key.created_at
        }
        for key in keys
    ]


# =====================================================
# REVOKE API KEY
# =====================================================

@app.delete("/api-keys/{key_id}", status_code=204)
def revoke_api_key(
    key_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    key = db.query(APIKey).filter(
        APIKey.id == key_id,
        APIKey.user_id == user.id
    ).first()

    if not key:

        raise HTTPException(
            status_code=404,
            detail="API key not found"
        )

    key.is_active = False

    db.commit()

    return None


# =====================================================
# USAGE ANALYTICS
# =====================================================

@app.get("/usage")
def get_usage(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    key_ids = [
        row[0] for row in db.query(APIKey.id).filter(
            APIKey.user_id == user.id
        ).all()
    ]

    if not key_ids:

        return {
            "total_requests": 0,
            "requests_last_24h": 0,
            "per_key": []
        }

    since = utcnow() - timedelta(hours=24)

    total_requests = db.query(
        func.count(APIUsage.id)
    ).filter(
        APIUsage.api_key_id.in_(key_ids)
    ).scalar() or 0

    requests_last_24h = db.query(
        func.count(APIUsage.id)
    ).filter(
        APIUsage.api_key_id.in_(key_ids),
        APIUsage.created_at >= since
    ).scalar() or 0

    per_key = db.query(
        APIKey.id,
        APIKey.name,
        APIKey.key_prefix,
        func.count(APIUsage.id).label("requests")
    ).outerjoin(
        APIUsage,
        APIUsage.api_key_id == APIKey.id
    ).filter(
        APIKey.user_id == user.id
    ).group_by(
        APIKey.id,
        APIKey.name,
        APIKey.key_prefix
    ).all()

    return {
        "total_requests": total_requests,
        "requests_last_24h": requests_last_24h,
        "per_key": [
            {
                "key_id": row.id,
                "name": row.name,
                "key_prefix": row.key_prefix,
                "requests": row.requests
            }
            for row in per_key
        ]
    }


# =====================================================
# PROTECTED AI ENDPOINT
# =====================================================

@app.post("/v1/ai/demo")
def ai_endpoint(
    payload: AIRequest,
    request: Request,
    api_key: APIKey = Depends(get_current_api_key),
    db: Session = Depends(get_db)
):

    # Enforce per-key sliding-window limit
    enforce_rate_limit(
        db,
        api_key.id,
        request.url.path
    )

    # This endpoint demonstrates the AI-BaaS infrastructure.
    # Connect an LLM provider here for actual inference.

    return {
        "message": "Request authenticated successfully",
        "api_key_id": api_key.id,
        "usage_recorded": True,
        "note": "Connect an AI model provider for actual inference."
    }


# =====================================================
# RUN SERVER
# =====================================================

if __name__ == "__main__":

    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        reload=True
    )
