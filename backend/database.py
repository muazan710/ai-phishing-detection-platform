"""PostgreSQL persistence for registered scanner users and their API keys."""

import os
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "url_detector_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)
    api_keys: Mapped[list["ApiKey"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class ApiKey(Base):
    __tablename__ = "url_detector_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("url_detector_users.id"), index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    key_prefix: Mapped[str] = mapped_column(String(24))
    raw_key: Mapped[str] = mapped_column(String(64))  # Store the full key for retrieval on login
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    user: Mapped[User] = relationship(back_populates="api_keys")


DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
engine = None
SessionLocal = None

# Try PostgreSQL first, fall back to SQLite if not configured
if DATABASE_URL:
    # Add a short connection timeout so the server doesn't hang forever if
    # PostgreSQL is unreachable (e.g. not running, firewall block, etc.).
    # connect_timeout is in seconds for psycopg2; pool_timeout is SQLAlchemy's
    # own queue timeout (how long to wait for a connection from the pool).
    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_timeout=3,
        connect_args={"connect_timeout": 3},
    )
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
else:
    # Fallback to SQLite for development/testing
    SQLITE_DB = os.path.join(os.path.dirname(__file__), "url_detector.db")
    engine = create_engine(
        f"sqlite:///{SQLITE_DB}",
        connect_args={"check_same_thread": False}
    )
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    print(f"[database] Using SQLite at {SQLITE_DB}")


def init_database() -> bool:
    if engine is None:
        return False
    try:
        Base.metadata.create_all(bind=engine)
        return True
    except Exception as e:
        print(f"[database] Error initializing database: {e}")
        return False


def get_db():
    if SessionLocal is None:
        from fastapi import HTTPException
        raise HTTPException(status_code=503, detail="Database is not configured. Set DATABASE_URL in backend/.env or ensure SQLite fallback is working.")
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
