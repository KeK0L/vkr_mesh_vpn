import json
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from db_pg import verify_relay_auth

RELAY_MAGIC = b"VPNRLY1"
LISTEN_HOST = os.environ.get("VPN_UDP_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("VPN_UDP_PORT", "8080"))
MAX_RELAY_PAYLOAD = int(os.environ.get("VPN_MAX_RELAY_BYTES", "1450"))
PEER_TTL_SEC = float(os.environ.get("VPN_UDP_PEER_TTL", "120.0"))
MAX_PPS_PER_IP = int(os.environ.get("VPN_UDP_MAX_PPS_PER_IP", "600"))


class SlidingRateLimiter:
    def __init__(self, max_per_sec: int, cleanup_interval_sec: float = 30.0):
        self.max_per_sec = max_per_sec
        self.cleanup_interval_sec = cleanup_interval_sec
        self._buckets: dict[str, tuple[float, int]] = {}
        self._last_cleanup = time.monotonic()

    def _cleanup_stale(self, now: float):
        if now - self._last_cleanup < self.cleanup_interval_sec:
            return
        self._last_cleanup = now
        stale_ips = [ip for ip, (win_start, _) in self._buckets.items() if now - win_start > 5.0]
        for ip in stale_ips:
            self._buckets.pop(ip, None)

    def allow(self, ip: str, now: float) -> bool:
        self._cleanup_stale(now)
        win_start, count = self._buckets.get(ip, (now, 0))
        if now - win_start >= 1.0:
            self._buckets[ip] = (now, 1)
            return True
        if count >= self.max_per_sec:
            return False
        self._buckets[ip] = (win_start, count + 1)
        return True


def run_udp_relay_stun(
    host: str = LISTEN_HOST,
    port: int = LISTEN_PORT,
    stop_event: threading.Event | None = None,
):
    stop = stop_event or threading.Event()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    sock.bind((host, port))
    sock.settimeout(0.5)

    active_by_vip: dict[str, tuple[tuple[str, int], int, str, float]] = {}
    addr_to_client: dict[tuple[str, int], tuple[str, int, str]] = {}
    rate_limiter = SlidingRateLimiter(MAX_PPS_PER_IP)
    lock = threading.Lock()

    print(f"[RELAY-STUN] Started on {host}:{port} (auth & group isolation enabled)", flush=True)
    try:
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                now = time.monotonic()
                with lock:
                    expired_vips = [
                        vip for vip, (_, _, _, ts) in active_by_vip.items() if now - ts > PEER_TTL_SEC
                    ]
                    for vip in expired_vips:
                        ep, _, _, _ = active_by_vip.pop(vip)
                        if addr_to_client.get(ep, (None,))[0] == vip:
                            addr_to_client.pop(ep, None)
                continue
            except OSError:
                break

            now = time.monotonic()
            if not rate_limiter.allow(addr[0], now):
                continue

            if data.startswith(RELAY_MAGIC):
                # Формат: VPNRLY1 (7B) + dst_vip_ipv4 (4B) + wire_pkt
                if len(data) < len(RELAY_MAGIC) + 4 + 1 or len(data) > MAX_RELAY_PAYLOAD:
                    continue
                try:
                    dst_ip = socket.inet_ntoa(data[len(RELAY_MAGIC):len(RELAY_MAGIC) + 4])
                except OSError:
                    continue
                payload = data[len(RELAY_MAGIC) + 4:]

                with lock:
                    sender_info = addr_to_client.get(addr)
                    target_info = active_by_vip.get(dst_ip)
                    if not sender_info or not target_info:
                        continue
                    _, sender_group_id, _ = sender_info
                    target_addr, target_group_id, _, target_ts = target_info
                    if sender_group_id != target_group_id or (now - target_ts) > PEER_TTL_SEC:
                        continue

                try:
                    sock.sendto(payload, target_addr)
                except OSError:
                    pass
                continue

            # Регистрация/STUN-запрос клиента:
            if len(data) <= 4096 and data.lstrip().startswith(b"{"):
                try:
                    msg = json.loads(data.decode("utf-8"))
                except Exception:
                    continue

                pub_key = str(msg.get("public_key") or "")
                vip = str(msg.get("virtual_ip") or "")
                group_id = msg.get("group_id")
                relay_ts = msg.get("relay_ts")
                relay_sig = str(msg.get("relay_sig") or "")

                if not verify_relay_auth(pub_key, vip, group_id, relay_ts, relay_sig):
                    # Неавторизованный пакет не регистрируем для Relay
                    continue

                try:
                    gid_int = int(group_id)
                except (TypeError, ValueError):
                    continue

                with lock:
                    prev = active_by_vip.get(vip)
                    if prev and prev[0] != addr and addr_to_client.get(prev[0], (None,))[0] == vip:
                        addr_to_client.pop(prev[0], None)
                    prev_for_addr = addr_to_client.get(addr)
                    if prev_for_addr and prev_for_addr[0] != vip:
                        old_vip_info = active_by_vip.get(prev_for_addr[0])
                        if old_vip_info and old_vip_info[0] == addr:
                            active_by_vip.pop(prev_for_addr[0], None)
                    active_by_vip[vip] = (addr, gid_int, pub_key, now)
                    addr_to_client[addr] = (vip, gid_int, pub_key)

                resp = json.dumps({
                    "my_external_addr": f"{addr[0]}:{addr[1]}",
                    "status": "verified",
                }).encode("utf-8")
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass
    finally:
        sock.close()
        print("[RELAY-STUN] Stopped", flush=True)


if __name__ == "__main__":
    ev = threading.Event()

    def _handle_sig(_signum, _frame):
        ev.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    run_udp_relay_stun(stop_event=ev)