import argparse
import os
import secrets
import sys
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import List, Optional

import bcrypt
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.orm import Session

SERVER_DIR = Path(__file__).resolve().parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from db_pg import (
    Device,
    DeviceGroupMembership,
    Group,
    InviteToken,
    User,
    allocate_virtual_ip,
    generate_group_secret,
    get_db_session,
    init_db,
    is_peer_online,
    issue_relay_auth,
    utcnow,
)

SECRET_KEY = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(32)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24
PEER_ONLINE_TTL_SEC = int(os.environ.get("VPN_PEER_ONLINE_TTL_SEC", "30"))
STUN_UDP_PORT = int(os.environ.get("VPN_UDP_PORT", "8080"))
STUN_HOST_OVERRIDE = ""

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")
CLI_COMMANDS = ("create-user", "delete-user", "set-password", "list-users", "-h", "--help")


def resolve_stun_endpoint(request: Request) -> tuple[str, int]:
    if STUN_HOST_OVERRIDE:
        host = STUN_HOST_OVERRIDE.split("://")[-1].split("/", 1)[0].split(":", 1)[0]
    else:
        forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
        if forwarded_host:
            host = forwarded_host.split(":", 1)[0]
        else:
            host = request.url.hostname or "127.0.0.1"
    return host, STUN_UDP_PORT


# -------------------------------------------------------------------
# Pydantic Схемы
# -------------------------------------------------------------------
class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class GroupCreate(BaseModel):
    name: str
    subnet_prefix: Optional[str] = "10.8.1."


class GroupResponse(BaseModel):
    id: int
    name: str
    subnet_prefix: str


class InviteTokenResponse(BaseModel):
    invite_token: str


class DeviceRegister(BaseModel):
    invite_token: str
    device_name: str
    public_key: str
    udp_addr: Optional[str] = None


class DeviceRegisterResponse(BaseModel):
    id: int
    name: str
    virtual_ip: str
    public_key: str
    group_id: int
    group_secret: str
    relay_ts: int
    relay_sig: str
    stun_host: str
    stun_port: int


class StunConfigResponse(BaseModel):
    stun_host: str
    stun_port: int


class UdpAddrUpdate(BaseModel):
    public_key: str
    udp_addr: Optional[str] = None
    is_online: Optional[bool] = True


# -------------------------------------------------------------------
# Вспомогательные функции и авторизация
# -------------------------------------------------------------------
def get_db():
    with get_db_session() as db:
        yield db


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id_str = payload.get("sub")
        if user_id_str is None:
            raise HTTPException(status_code=401, detail="Недействительный токен")
        user_id = int(user_id_str)
    except (jwt.PyJWTError, ValueError):
        raise HTTPException(status_code=401, detail="Ошибка авторизации")

    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=401, detail="Пользователь не найден")
    return user


def bootstrap_admin_if_needed():
    admin_email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
    admin_password = os.environ.get("ADMIN_PASSWORD") or ""
    init_db()
    if not admin_email or not admin_password:
        return
    with get_db_session() as db:
        existing = db.execute(select(User).where(User.email == admin_email)).scalar_one_or_none()
        if not existing:
            db.add(
                User(
                    email=admin_email,
                    hashed_password=hash_password(admin_password),
                    is_admin=True,
                )
            )


def create_user_record(db: Session, email: str, password: str, is_admin: bool = False) -> User:
    clean_email = email.strip().lower()
    if db.execute(select(User).where(User.email == clean_email)).scalar_one_or_none():
        raise ValueError("Пользователь с таким email уже существует")
    if not password:
        raise ValueError("Пароль не может быть пустым")
    user = User(
        email=clean_email,
        hashed_password=hash_password(password),
        is_admin=bool(is_admin),
    )
    db.add(user)
    db.flush()
    db.refresh(user)
    return user


def _find_user_for_cli(db: Session, email: Optional[str], user_id: Optional[int]) -> User:
    if user_id is not None:
        user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    elif email:
        user = db.execute(select(User).where(User.email == email.strip().lower())).scalar_one_or_none()
    else:
        raise ValueError("Укажите --email или --id")
    if not user:
        raise ValueError("Пользователь не найден")
    return user


# -------------------------------------------------------------------
# FastAPI Приложение и Эндпоинты
# -------------------------------------------------------------------
@asynccontextmanager
async def lifespan(_app: FastAPI):
    bootstrap_admin_if_needed()
    yield


app = FastAPI(title="P2P VPN Control Server API", version="2.0.2", lifespan=lifespan)


@app.post("/auth/register", status_code=status.HTTP_403_FORBIDDEN, tags=["Auth"])
def public_register_disabled():
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Открытая регистрация отключена. Учётные записи создаёт администратор.",
    )


@app.post("/auth/login", response_model=TokenResponse, tags=["Auth"])
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    clean_email = form_data.username.strip().lower()
    user = db.execute(select(User).where(User.email == clean_email)).scalar_one_or_none()
    if not user or not bcrypt.checkpw(form_data.password.encode("utf-8"), user.hashed_password.encode("utf-8")):
        raise HTTPException(status_code=400, detail="Неверный email или пароль")

    access_token = create_access_token(data={"sub": str(user.id), "admin": bool(user.is_admin)})
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/groups", response_model=GroupResponse, tags=["Groups"])
def create_group(group_data: GroupCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    group = Group(
        name=group_data.name.strip(),
        subnet_prefix=(group_data.subnet_prefix or "10.8.1.").strip(),
        group_secret=generate_group_secret(),
        user_id=user.id,
    )
    db.add(group)
    db.flush()
    db.refresh(group)
    return {"id": group.id, "name": group.name, "subnet_prefix": group.subnet_prefix}


@app.get("/groups", response_model=List[GroupResponse], tags=["Groups"])
def list_my_groups(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.execute(select(Group).where(Group.user_id == user.id)).scalars().all()


@app.post("/groups/{group_id}/invite-token", response_model=InviteTokenResponse, tags=["Groups"])
def generate_invite_token(group_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    group = db.execute(
        select(Group).where(Group.id == group_id, Group.user_id == user.id)
    ).scalar_one_or_none()
    if not group:
        raise HTTPException(status_code=404, detail="Группа не найдена или доступ запрещён")

    raw_token = secrets.token_urlsafe(16)
    invite = InviteToken(token=raw_token, group_id=group.id, is_used=False)
    db.add(invite)
    db.flush()
    return {"invite_token": raw_token}


@app.post("/devices/register", response_model=DeviceRegisterResponse, tags=["Devices"])
def register_device(dev_data: DeviceRegister, request: Request, db: Session = Depends(get_db)):
    invite = db.execute(
        select(InviteToken).where(InviteToken.token == dev_data.invite_token).with_for_update()
    ).scalar_one_or_none()
    if not invite:
        raise HTTPException(status_code=400, detail="Недействительный инвайт-токен")
    if invite.is_used:
        raise HTTPException(status_code=400, detail="Инвайт-токен уже использован")

    group = db.execute(
        select(Group).where(Group.id == invite.group_id).with_for_update()
    ).scalar_one_or_none()
    if not group:
        raise HTTPException(status_code=404, detail="Сеть для токена не найдена")

    if not group.group_secret:
        group.group_secret = generate_group_secret()

    clean_pub_key = dev_data.public_key.strip()
    clean_name = dev_data.device_name.strip()
    if not clean_pub_key or not clean_name:
        raise HTTPException(status_code=400, detail="Имя устройства и публичный ключ обязательны")

    device = db.execute(
        select(Device).where(Device.public_key == clean_pub_key)
    ).scalar_one_or_none()
    if not device:
        device = Device(name=clean_name, public_key=clean_pub_key)
        db.add(device)
        db.flush()
        db.refresh(device)
    else:
        device.name = clean_name

    membership = db.execute(
        select(DeviceGroupMembership).where(
            DeviceGroupMembership.device_id == device.id,
            DeviceGroupMembership.group_id == group.id,
        )
    ).scalar_one_or_none()

    if not membership:
        virtual_ip = allocate_virtual_ip(db, group.id, group.subnet_prefix)
        membership = DeviceGroupMembership(
            device_id=device.id,
            group_id=group.id,
            virtual_ip=virtual_ip,
        )
        db.add(membership)

    now = utcnow()
    membership.is_online = True
    membership.last_seen = now
    if dev_data.udp_addr:
        membership.udp_addr = dev_data.udp_addr
    invite.is_used = True
    db.flush()
    db.refresh(membership)

    relay_auth = issue_relay_auth(device.public_key, membership.virtual_ip, group.id)
    stun_host, stun_port = resolve_stun_endpoint(request)
    return {
        "id": device.id,
        "name": device.name,
        "virtual_ip": membership.virtual_ip,
        "public_key": device.public_key,
        "group_id": group.id,
        "group_secret": group.group_secret,
        "relay_ts": relay_auth["relay_ts"],
        "relay_sig": relay_auth["relay_sig"],
        "stun_host": stun_host,
        "stun_port": stun_port,
    }


@app.get("/devices/stun-config", response_model=StunConfigResponse, tags=["Devices"])
def get_stun_config(request: Request):
    stun_host, stun_port = resolve_stun_endpoint(request)
    return {"stun_host": stun_host, "stun_port": stun_port}


@app.delete("/devices/{device_id}", tags=["Devices"])
def delete_device(
    device_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404, detail="Устройство не найдено")

    if not user.is_admin:
        owned_groups = select(Group.id).where(Group.user_id == user.id)
        has_access = db.execute(
            select(DeviceGroupMembership.id).where(
                DeviceGroupMembership.device_id == device.id,
                DeviceGroupMembership.group_id.in_(owned_groups),
            )
        ).first()
        if not has_access:
            raise HTTPException(status_code=403, detail="Недостаточно прав для удаления устройства")

    db.delete(device)
    return {"message": "Устройство успешно удалено"}


@app.get("/devices/peers", tags=["Devices"])
def get_peers(public_key: str, db: Session = Depends(get_db)):
    device = db.execute(select(Device).where(Device.public_key == public_key)).scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404, detail="Устройство не зарегистрировано в сети")

    current_membership = db.execute(
        select(DeviceGroupMembership)
        .where(DeviceGroupMembership.device_id == device.id)
        .order_by(DeviceGroupMembership.last_seen.desc())
    ).scalars().first()

    if not current_membership:
        raise HTTPException(status_code=404, detail="Устройство не состоит ни в одной группе")

    now = utcnow()
    current_membership.is_online = True
    current_membership.last_seen = now

    peer_memberships = db.execute(
        select(DeviceGroupMembership).where(
            DeviceGroupMembership.group_id == current_membership.group_id,
            DeviceGroupMembership.device_id != device.id,
        )
    ).scalars().all()

    result = []
    for m in peer_memberships:
        peer_dev = m.device
        online_now = is_peer_online(bool(m.is_online and m.udp_addr), m.last_seen, max_age_sec=PEER_ONLINE_TTL_SEC)
        if m.is_online != online_now:
            m.is_online = online_now
        if not online_now and m.udp_addr is not None:
            m.udp_addr = None

        result.append({
            "id": peer_dev.id,
            "name": peer_dev.name,
            "virtual_ip": m.virtual_ip,
            "public_key": peer_dev.public_key,
            "is_online": online_now,
            "udp_addr": m.udp_addr if online_now else None,
        })

    return result


@app.post("/devices/udp-addr", tags=["Devices"])
def update_udp_addr(data: UdpAddrUpdate, db: Session = Depends(get_db)):
    device = db.execute(select(Device).where(Device.public_key == data.public_key)).scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404, detail="Устройство не найдено")

    current_membership = db.execute(
        select(DeviceGroupMembership)
        .where(DeviceGroupMembership.device_id == device.id)
        .order_by(DeviceGroupMembership.last_seen.desc())
    ).scalars().first()

    if not current_membership:
        raise HTTPException(status_code=404, detail="Устройство не состоит ни в одной группе")

    current_membership.udp_addr = data.udp_addr
    current_membership.is_online = bool(data.is_online and data.udp_addr)
    current_membership.last_seen = utcnow()
    return {"message": "UDP адрес обновлён"}


# -------------------------------------------------------------------
# CLI для администрирования пользователей
# -------------------------------------------------------------------
def cli_main():
    parser = argparse.ArgumentParser(description="Mesh VPN Control Server CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    create_cmd = sub.add_parser("create-user", help="Создать пользователя")
    create_cmd.add_argument("--email", required=True, help="Email пользователя")
    create_cmd.add_argument("--password", required=True, help="Пароль пользователя")
    create_cmd.add_argument("--admin", action="store_true", help="Выдать права администратора")

    delete_cmd = sub.add_parser("delete-user", help="Удалить пользователя")
    delete_group = delete_cmd.add_mutually_exclusive_group(required=True)
    delete_group.add_argument("--email", help="Email пользователя")
    delete_group.add_argument("--id", type=int, dest="user_id", help="ID пользователя")

    passwd_cmd = sub.add_parser("set-password", help="Изменить пароль пользователя")
    passwd_group = passwd_cmd.add_mutually_exclusive_group(required=True)
    passwd_group.add_argument("--email", help="Email пользователя")
    passwd_group.add_argument("--id", type=int, dest="user_id", help="ID пользователя")
    passwd_cmd.add_argument("--password", required=True, help="Новый пароль")

    sub.add_parser("list-users", help="Список пользователей")

    args = parser.parse_args()
    init_db()

    try:
        with get_db_session() as db:
            if args.command == "create-user":
                user = create_user_record(db, args.email, args.password, is_admin=args.admin)
                print(f"[OK] Создан пользователь id={user.id}, email={user.email}, is_admin={user.is_admin}")
            elif args.command == "delete-user":
                user = _find_user_for_cli(db, args.email, args.user_id)
                user_id, user_email = user.id, user.email
                db.delete(user)
                print(f"[OK] Удалён пользователь id={user_id}, email={user_email}")
            elif args.command == "set-password":
                if not args.password:
                    raise ValueError("Пароль не может быть пустым")
                user = _find_user_for_cli(db, args.email, args.user_id)
                user.hashed_password = hash_password(args.password)
                print(f"[OK] Обновлён пароль пользователя id={user.id}, email={user.email}")
            elif args.command == "list-users":
                users = db.execute(select(User).order_by(User.id)).scalars().all()
                if not users:
                    print("Пользователи не найдены.")
                else:
                    id_rows = [f"id={u.id}" for u in users]
                    email_rows = [f"email={u.email}" for u in users]
                    admin_rows = [f"is_admin={u.is_admin}" for u in users]

                    id_w = max(len(s) for s in id_rows)
                    email_w = max(len(s) for s in email_rows)

                    for id_col, email_col, admin_col in zip(id_rows, email_rows, admin_rows):
                        print(f"{id_col:<{id_w}}  {email_col:<{email_w}}  {admin_col}")

    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in CLI_COMMANDS:
        cli_main()
    else:
        import uvicorn
        uvicorn.run(app, host="0.0.0.0", port=8000)
