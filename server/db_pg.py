import hashlib
import hmac
import ipaddress
import os
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    create_engine,
    select,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+psycopg://mesh_vpn:CHANGE_ME_STRONG_DB_PASSWORD@127.0.0.1:5432/vpn_control",
)
RELAY_AUTH_SECRET = os.environ.get(
    "RELAY_AUTH_SECRET",
    "CHANGE_ME_RANDOM_RELAY_HMAC_SECRET_64_CHARS",
).encode("utf-8")

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    future=True,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_admin = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    groups = relationship(
        "Group",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Group(Base):
    __tablename__ = "groups"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    subnet_prefix = Column(String, default="10.8.1.", nullable=False)
    group_secret = Column(String, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True)

    owner = relationship("User", back_populates="groups")
    memberships = relationship("DeviceGroupMembership", back_populates="group", cascade="all, delete-orphan")
    invite_tokens = relationship("InviteToken", back_populates="group", cascade="all, delete-orphan")


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    public_key = Column(String, unique=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    memberships = relationship("DeviceGroupMembership", back_populates="device", cascade="all, delete-orphan")


class DeviceGroupMembership(Base):
    __tablename__ = "device_group_memberships"
    __table_args__ = (
        UniqueConstraint("group_id", "device_id", name="uq_group_device"),
        UniqueConstraint("group_id", "virtual_ip", name="uq_group_virtual_ip"),
    )

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    group_id = Column(Integer, ForeignKey("groups.id", ondelete="CASCADE"), nullable=False)
    virtual_ip = Column(String, nullable=False)
    udp_addr = Column(String, nullable=True)
    is_online = Column(Boolean, default=False, nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=True)

    device = relationship("Device", back_populates="memberships")
    group = relationship("Group", back_populates="memberships")


class InviteToken(Base):
    __tablename__ = "invite_tokens"

    id = Column(Integer, primary_key=True, index=True)
    token = Column(String, unique=True, index=True, nullable=False)
    group_id = Column(Integer, ForeignKey("groups.id", ondelete="CASCADE"), nullable=False)
    is_used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    group = relationship("Group", back_populates="invite_tokens")


def init_db():
    Base.metadata.create_all(bind=engine)


@contextmanager
def get_db_session():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def generate_group_secret() -> str:
    return secrets.token_hex(32)


def allocate_virtual_ip(db, group_id: int, subnet_prefix: str = "10.8.1.") -> str:
    """Атомарно выбирает первый свободный IPv4 (.2..254) внутри активной транзакции."""
    db.execute(select(Group.id).where(Group.id == group_id).with_for_update()).scalar_one()
    rows = db.execute(
        select(DeviceGroupMembership.virtual_ip)
        .where(DeviceGroupMembership.group_id == group_id)
        .with_for_update()
    ).scalars().all()
    used = set(rows)

    prefix = subnet_prefix.strip()
    if prefix.endswith("/24"):
        prefix = prefix[:-3]
    if prefix.endswith(".0"):
        prefix = prefix[:-2]
    if not prefix.endswith("."):
        prefix = f"{prefix}."

    for host in range(2, 255):
        candidate = f"{prefix}{host}"
        ipaddress.IPv4Address(candidate)
        if candidate not in used:
            return candidate
    raise RuntimeError(f"Нет свободных IP-адресов в сети {prefix}0/24")


def is_peer_online(is_online: bool, last_seen: datetime | None, max_age_sec: int = 45) -> bool:
    if not is_online or last_seen is None:
        return False
    now = utcnow()
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    return (now - last_seen) <= timedelta(seconds=max_age_sec)


def issue_relay_auth(public_key: str, virtual_ip: str, group_id: int, ts_sec: int | None = None) -> dict:
    """Формирует подписанный токен для регистрации клиента на UDP STUN/Relay."""
    ts = int(time.time()) if ts_sec is None else int(ts_sec)
    msg = f"{public_key}|{virtual_ip}|{group_id}|{ts}".encode("utf-8")
    sig = hmac.new(RELAY_AUTH_SECRET, msg, hashlib.sha256).hexdigest()
    return {"relay_ts": ts, "relay_sig": sig, "group_id": group_id}


def verify_relay_auth(
    public_key: str,
    virtual_ip: str,
    group_id: int,
    relay_ts: int,
    relay_sig: str,
    max_age_sec: int = 86400,
) -> bool:
    if not public_key or not virtual_ip or not group_id or not relay_sig:
        return False
    try:
        ts_int = int(relay_ts)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - ts_int) > max_age_sec:
        return False
    msg = f"{public_key}|{virtual_ip}|{int(group_id)}|{ts_int}".encode("utf-8")
    expected = hmac.new(RELAY_AUTH_SECRET, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(str(relay_sig), expected)
