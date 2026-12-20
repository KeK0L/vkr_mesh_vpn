import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict


class ReplayCache:
    """Потокобезопасный кэш последних nonce для защиты от повторного воспроизведения рукопожатий."""

    def __init__(self, max_entries: int = 4096, ttl_sec: float = 120.0):
        self.max_entries = max_entries
        self.ttl_sec = ttl_sec
        self._seen = OrderedDict()
        self._lock = threading.Lock()

    def check_and_add(self, key: tuple, now_ts: float) -> bool:
        cutoff = now_ts - self.ttl_sec
        with self._lock:
            while self._seen:
                _oldest_key, oldest_ts = next(iter(self._seen.items()))
                if oldest_ts < cutoff:
                    self._seen.popitem(last=False)
                else:
                    break

            if key in self._seen:
                return False

            self._seen[key] = now_ts
            while len(self._seen) > self.max_entries:
                self._seen.popitem(last=False)
            return True


def derive_auth_key(group_secret: str | bytes | None, local_vip: str, peer_vip: str) -> bytes:
    """
    Выводит ключ HMAC-SHA256 для пары виртуальных IP строго из секрета сети/группы.
    Для широковещательных рукопожатий (peer_vip == '*') используется общий групповой ключ.
    """
    if isinstance(group_secret, bytes):
        base = group_secret
    elif isinstance(group_secret, str):
        base = group_secret.strip().encode("utf-8")
    else:
        base = b""

    if not base:
        raise ValueError("Не задан групповой секрет (group_secret / VPN_GROUP_PSK) для подписи рукопожатий")

    if peer_vip == "*":
        return hashlib.sha256(b"P2P-HSH-BCAST-V1|" + base).digest()

    a, b = sorted([local_vip, peer_vip])
    return hashlib.sha256(
        b"P2P-HSH-AUTH-V1|" + base + b"|" + a.encode("utf-8") + b"|" + b.encode("utf-8")
    ).digest()


def build_signed_handshake(
    magic: bytes,
    local_vip: str,
    target_peer_vip: str,
    pub_bytes: bytes,
    auth_key: bytes,
) -> bytes:
    """
    Формат пакета рукопожатия:
    [7B magic][1B vip_len][local_vip][8B ts_ms][8B nonce][32B hmac][pub_bytes]
    """
    vip_b = local_vip.encode("utf-8")
    ts_ms = int(time.time() * 1000)
    nonce = secrets.token_bytes(8)
    ts_b = ts_ms.to_bytes(8, "big")
    target_b = (target_peer_vip or "*").encode("utf-8")

    payload_to_mac = (
        magic
        + bytes([len(vip_b)])
        + vip_b
        + target_b
        + ts_b
        + nonce
        + pub_bytes
    )
    mac = hmac.new(auth_key, payload_to_mac, hashlib.sha256).digest()

    return (
        magic
        + bytes([len(vip_b)])
        + vip_b
        + ts_b
        + nonce
        + mac
        + pub_bytes
    )


def verify_and_parse_handshake(
    data: bytes,
    magic: bytes,
    local_vip: str,
    auth_key_resolver,
    replay_cache: ReplayCache,
    now_mono: float,
    max_skew_sec: float = 30.0,
):
    """
    Проверяет целостность, метку времени, nonce и HMAC рукопожатия.
    Возвращает (peer_vip, peer_pub) или None при ошибке.
    """
    m_len = len(magic)
    if len(data) < m_len + 1 + 1 + 8 + 8 + 32 + 1:
        return None

    idx = m_len
    vip_len = data[idx]
    idx += 1
    if vip_len <= 0 or idx + vip_len + 8 + 8 + 32 + 1 > len(data):
        return None
    peer_vip = data[idx : idx + vip_len].decode("utf-8", errors="ignore")
    idx += vip_len

    if not peer_vip or peer_vip == local_vip:
        return None

    ts_b = data[idx : idx + 8]
    idx += 8
    nonce = data[idx : idx + 8]
    idx += 8
    mac = data[idx : idx + 32]
    idx += 32
    peer_pub = data[idx:]

    if len(peer_pub) != 32:
        return None

    ts_ms = int.from_bytes(ts_b, "big")
    now_ms = int(time.time() * 1000)
    if abs(now_ms - ts_ms) > int(max_skew_sec * 1000):
        return None

    vip_b = peer_vip.encode("utf-8")

    valid_mac = False
    candidates = [
        (auth_key_resolver(peer_vip), local_vip.encode("utf-8")),
        (auth_key_resolver("*"), b"*"),
    ]
    for key_cand, target_hint in candidates:
        if not key_cand:
            continue
        msg = (
            magic
            + bytes([len(vip_b)])
            + vip_b
            + target_hint
            + ts_b
            + nonce
            + peer_pub
        )
        expected_mac = hmac.new(key_cand, msg, hashlib.sha256).digest()
        if hmac.compare_digest(mac, expected_mac):
            valid_mac = True
            break

    if not valid_mac:
        return None

    if not replay_cache.check_and_add((peer_vip, nonce), now_mono):
        return None

    return peer_vip, peer_pub