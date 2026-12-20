import argparse
import json
import logging
import os
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, urlunparse
import requests

ROOT_DIR = Path(__file__).resolve().parent
CLIENT_CORE_DIR = ROOT_DIR / "client" / "core"
for _p in (ROOT_DIR, CLIENT_CORE_DIR):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

from client.core.mesh_engine import MeshTunnelEngine

logging.basicConfig(level=logging.INFO, format="[CLIENT-CLI] %(asctime)s - %(message)s")

DEFAULT_SERVER_URL = "https://mesh-vpn.kek0l.fun:1443/control/"


def build_service_urls(raw_url: str) -> tuple[str, str]:
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("Не указан адрес сервера")

    if "://" not in cleaned:
        host_part = cleaned.split("/", 1)[0].split(":", 1)[0].lower()
        scheme = "http" if host_part in ("localhost", "127.0.0.1") else "https"
        cleaned = f"{scheme}://{cleaned}"

    parsed = urlparse(cleaned)
    path = parsed.path.rstrip("/")
    for suffix in ("/control", "/stun"):
        if path.endswith(suffix):
            path = path[: -len(suffix)].rstrip("/")

    base_url = urlunparse((parsed.scheme, parsed.netloc, path, "", "", "")).rstrip("/")
    return f"{base_url}/control", f"{base_url}/stun"


def get_default_config_path() -> str:
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve().parent / "device_config.json")
    return str(Path(__file__).resolve().parent / "device_config.json")


def load_or_create_config(config_file: str, device_name: str | None) -> dict:
    cfg = {}
    if os.path.exists(config_file):
        try:
            with open(config_file, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception:
            cfg = {}

    if not cfg.get("public_key"):
        cfg["public_key"] = f"gost_pub_key_{secrets.token_hex(8)}"
    if device_name:
        cfg["device_name"] = device_name
    elif not cfg.get("device_name"):
        cfg["device_name"] = "cli-node"

    save_config(config_file, cfg)
    return cfg


def save_config(config_file: str, cfg: dict):
    try:
        parent = Path(config_file).resolve().parent
        parent.mkdir(parents=True, exist_ok=True)
        with open(config_file, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=4)
    except Exception as e:
        logging.warning(f"Не удалось сохранить конфиг '{config_file}': {e}")


def _extract_http_error_detail(resp: requests.Response) -> str:
    raw_text = (resp.text or "").strip()
    try:
        data = resp.json()
        if isinstance(data, dict):
            if data.get("detail"):
                return str(data["detail"])
            if data.get("message"):
                return str(data["message"])
    except ValueError:
        pass
    return raw_text or resp.reason or "Неизвестная ошибка сервера"


def register_device_http(control_url: str, invite_token: str, device_name: str, public_key: str) -> dict:
    url = f"{control_url.rstrip('/')}/devices/register"
    try:
        resp = requests.post(
            url,
            json={
                "invite_token": invite_token,
                "device_name": device_name,
                "public_key": public_key,
            },
            timeout=5,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Сетевая ошибка при обращении к {url}: {exc}") from exc

    if not resp.ok:
        detail = _extract_http_error_detail(resp)
        raise RuntimeError(f"Ошибка регистрации устройства (HTTPS {resp.status_code} на {url}): {detail}")

    return resp.json()


def main():
    parser = argparse.ArgumentParser(description="Mesh VPN Client")
    parser.add_argument("--server", default=DEFAULT_SERVER_URL, help="Адрес Control-сервера")
    parser.add_argument("--token", default="", help="Инвайт-токен (не обязателен, если конфиг уже зарегистрирован)")
    parser.add_argument("--name", default="", help="Имя узла")
    parser.add_argument("--tun", default="tun0", help="Имя TUN-интерфейса")
    parser.add_argument("--config", default=get_default_config_path(), help="Путь к device_config.json")
    args = parser.parse_args()

    control_url, stun_url = build_service_urls(args.server)
    cfg = load_or_create_config(args.config, args.name or None)
    public_key = cfg["public_key"]

    if args.token.strip():
        reg_data = register_device_http(control_url, args.token.strip(), cfg["device_name"], public_key)
        cfg["virtual_ip"] = reg_data.get("virtual_ip")
        if reg_data.get("group_id") is not None:
            cfg["group_id"] = reg_data.get("group_id")
        if reg_data.get("group_secret"):
            cfg["group_secret"] = reg_data.get("group_secret")
        if reg_data.get("relay_ts") is not None:
            cfg["relay_ts"] = reg_data.get("relay_ts")
        if reg_data.get("relay_sig"):
            cfg["relay_sig"] = reg_data.get("relay_sig")
        if reg_data.get("stun_host"):
            cfg["stun_host"] = reg_data.get("stun_host")
        if reg_data.get("stun_port") is not None:
            cfg["stun_port"] = reg_data.get("stun_port")
        save_config(args.config, cfg)

    virtual_ip = cfg.get("virtual_ip")
    if not virtual_ip:
        raise RuntimeError("Не найден virtual_ip: укажите --token для регистрации устройства.")

    engine = MeshTunnelEngine(
        server_url=control_url,
        public_key=public_key,
        virtual_ip=virtual_ip,
        group_id=cfg.get("group_id"),
        group_secret=cfg.get("group_secret"),
        relay_ts=cfg.get("relay_ts"),
        relay_sig=cfg.get("relay_sig"),
        tun_name=args.tun,
        http_client=requests,
        on_log=logging.info,
        stun_url=stun_url,
        stun_host=cfg.get("stun_host"),
        stun_port=cfg.get("stun_port"),
    )

    engine.start()
    logging.info(f"Туннель {engine.tun_name} активен с IP {virtual_ip}. Нажмите Ctrl+C для выхода.")
    try:
        while not engine.stop_event.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        logging.info("Остановка клиента...")
    finally:
        engine.stop(notify_server=True)
        logging.info("Туннель отключен.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        logging.error(str(exc))
        sys.exit(1)