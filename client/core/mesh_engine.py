import hashlib
import json
import os
import platform
import select
import socket
import threading
import time
from collections import deque
from urllib.parse import urlparse, urlunparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

import client.core.vpn_core as vpn_core
from client.core.p2p_security import (
    ReplayCache,
    build_signed_handshake,
    derive_auth_key,
    verify_and_parse_handshake,
)

SESSION_MAGIC = b"VPNSES1"
HANDSHAKE_MAGIC = b"VPNHSH1"
RELAY_MAGIC = b"VPNRLY1"
PUNCH_MAGIC = b"VPNPNCH1"
PUNCH_ACK_MAGIC = b"VPNPNAK1"

RELAY_PORT = 8080
PENDING_PKTS_PER_PEER = 16
PENDING_PKT_TTL_SEC = 1.5
REKEY_INTERVAL_SEC = 600.0
REKEY_MAX_PACKETS = 500_000
GRACE_WINDOW_SEC = 20.0
LAN_STALE_SEC = 8.0
P2P_FRESH_SEC = 6.0
P2P_MAX_RTT_MS = 180.0
PEER_SESSION_IDLE_SEC = 18.0
HANDSHAKE_REPLY_COOLDOWN_SEC = 3.0
LAN_PORT = 8082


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


def extract_server_host(server_url: str) -> str:
    parsed = urlparse(server_url.strip())
    if parsed.hostname:
        return parsed.hostname
    raw = server_url.strip().split("://")[-1].split("/")[0]
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")]
    return raw.split(":")[0]


def resolve_ipv4_set(host: str, port: int) -> set[str]:
    ips = set()
    try:
        for info in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM):
            ip = info[4][0]
            if ip:
                ips.add(ip)
    except OSError:
        pass
    try:
        socket.inet_aton(host)
        ips.add(host)
    except OSError:
        pass
    return ips


def parse_ipv4_addrs(packet: bytes):
    """Возвращает (src_ip, dst_ip), если packet выглядит как IPv4-пакет."""
    if not packet or len(packet) < 20:
        return None, None
    version = (packet[0] >> 4) & 0x0F
    if version != 4:
        return None, None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl:
        return None, None
    return socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20])


def is_icmp_ipv4(packet: bytes) -> bool:
    """Возвращает True, если IPv4-пакет имеет протокол ICMP (1)."""
    if not packet or len(packet) < 20:
        return False
    if ((packet[0] >> 4) & 0x0F) != 4:
        return False
    return packet[9] == 1


def make_session_id(vip_1: str, vip_2: str, salt: bytes = b"") -> bytes:
    a, b = sorted([vip_1, vip_2])
    h = hashlib.blake2b(f"{a}:{b}".encode("utf-8"), digest_size=4)
    if salt:
        h.update(salt)
    return h.digest()


class FastPeerKeyExchange:
    """Эфемерный обмен ключами X25519 для парных сессий."""

    def __init__(self):
        self.regenerate()

    def regenerate(self):
        self._priv = x25519.X25519PrivateKey.generate()
        self.pub_bytes = self._priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def derive_pair_crypto(self, peer_pub: bytes, local_vip: str, peer_vip: str):
        if not peer_pub or len(peer_pub) != 32:
            raise ValueError("Некорректная длина X25519 ключа пира")

        peer_key = x25519.X25519PublicKey.from_public_bytes(peer_pub)
        shared = self._priv.exchange(peer_key)

        pair_a, pair_b = sorted([local_vip, peer_vip])
        ctx_tag = f"{pair_a}|{pair_b}".encode("utf-8")
        seed = hashlib.sha256(b"KUZ-CTR-SESSION-SEED-V2|" + ctx_tag + b"|" + shared).digest()

        if local_vip < peer_vip:
            tx_key = hashlib.sha256(seed + b"|A2B|K").digest()
            tx_iv = hashlib.sha256(seed + b"|A2B|IV").digest()[:8]
            rx_key = hashlib.sha256(seed + b"|B2A|K").digest()
            rx_iv = hashlib.sha256(seed + b"|B2A|IV").digest()[:8]
        else:
            tx_key = hashlib.sha256(seed + b"|B2A|K").digest()
            tx_iv = hashlib.sha256(seed + b"|B2A|IV").digest()[:8]
            rx_key = hashlib.sha256(seed + b"|A2B|K").digest()
            rx_iv = hashlib.sha256(seed + b"|A2B|IV").digest()[:8]

        tx_crypto = vpn_core.GostCrypto(tx_key, tx_iv)
        rx_crypto = vpn_core.GostCrypto(rx_key, rx_iv)
        sid = make_session_id(local_vip, peer_vip, salt=seed[:8])
        punch_wire = SESSION_MAGIC + sid + tx_crypto.transform(PUNCH_MAGIC)
        punch_ack_wire = SESSION_MAGIC + sid + tx_crypto.transform(PUNCH_ACK_MAGIC)
        return sid, tx_crypto, rx_crypto, punch_wire, punch_ack_wire


class PeerSession:
    __slots__ = (
        "peer_vip",
        "peer_pub",
        "sid",
        "tx_crypto",
        "rx_crypto",
        "punch_wire",
        "punch_ack_wire",
        "created_at",
        "tx_packets",
        "prev_sid",
        "prev_rx_crypto",
        "prev_rx_until",
    )

    def __init__(
        self,
        peer_vip: str,
        peer_pub: bytes,
        sid: bytes,
        tx_crypto,
        rx_crypto,
        punch_wire: bytes,
        punch_ack_wire: bytes,
        now_ts: float,
    ):
        self.peer_vip = peer_vip
        self.peer_pub = peer_pub
        self.sid = sid
        self.tx_crypto = tx_crypto
        self.rx_crypto = rx_crypto
        self.punch_wire = punch_wire
        self.punch_ack_wire = punch_ack_wire
        self.created_at = now_ts
        self.tx_packets = 0
        self.prev_sid = None
        self.prev_rx_crypto = None
        self.prev_rx_until = 0.0

    def rotate_from(self, prev: "PeerSession", now_ts: float):
        self.prev_sid = prev.sid
        self.prev_rx_crypto = prev.rx_crypto
        self.prev_rx_until = now_ts + GRACE_WINDOW_SEC


class RouteMetrics:
    """Оценка актуальности и RTT путей (LAN / P2P) по каждому пиру."""

    __slots__ = ("last_lan_rx", "last_p2p_rx", "last_punch_sent_ts", "rtt_ms", "missed_punches")

    def __init__(self):
        self.last_lan_rx = 0.0
        self.last_p2p_rx = 0.0
        self.last_punch_sent_ts = 0.0
        self.rtt_ms = None
        self.missed_punches = 0

    def record_rtt(self, rtt_ms: float):
        if rtt_ms < 0:
            return
        if self.rtt_ms is None:
            self.rtt_ms = rtt_ms
        else:
            self.rtt_ms = 0.75 * self.rtt_ms + 0.25 * rtt_ms
        self.missed_punches = 0


class MeshTunnelEngine:
    """Общий сетевой движок."""

    def __init__(
        self,
        server_url: str,
        public_key: str,
        virtual_ip: str,
        group_id: int | None = None,
        group_secret: str | None = None,
        relay_ts: int | None = None,
        relay_sig: str | None = None,
        tun_name: str | None = None,
        http_client=None,
        on_log=None,
        on_route_stats=None,
        stun_url: str | None = None,
        stun_host: str | None = None,
        stun_port: int | None = None,
    ):
        resolved_control, resolved_stun = build_service_urls(server_url)
        if stun_url:
            _, resolved_stun = build_service_urls(stun_url)

        self.server_url = resolved_control
        self.stun_url = resolved_stun
        self.stun_host = (stun_host or "").strip() or None
        self.stun_port = int(stun_port) if stun_port is not None else None
        self.public_key = public_key
        self.virtual_ip = virtual_ip
        self.group_id = group_id
        self.group_secret = (group_secret or os.environ.get("VPN_GROUP_PSK") or "").strip()
        self.relay_ts = relay_ts
        self.relay_sig = relay_sig
        self.tun_name = tun_name or ("VPN0" if platform.system() == "Windows" else "tun0")
        self._http = http_client
        self._on_log = on_log or (lambda _msg: None)
        self._on_route_stats = on_route_stats or (lambda _stats: None)

        self.stop_event = threading.Event()
        self.tun = None
        self.udp_sock = None
        self.lan_sock = None
        self._threads = []

    def _log(self, msg: str):
        self._on_log(msg)

    def _get_http(self):
        if self._http is not None:
            return self._http
        import requests

        return requests

    def _resolve_stun_target(self) -> tuple[str, int]:
        host = self.stun_host
        port = self.stun_port
        if not host or port is None:
            try:
                resp = self._get_http().get(f"{self.server_url}/stun-config", timeout=3)
                if resp.status_code == 200:
                    data = resp.json()
                    if not host and data.get("stun_host"):
                        host = str(data["stun_host"]).strip()
                    if port is None and data.get("stun_port") is not None:
                        port = int(data["stun_port"])
            except Exception:
                pass

        if not host:
            host = extract_server_host(self.server_url)
        if port is None:
            port = RELAY_PORT
        return host, int(port)

    def start(self):
        priv_ok, priv_msg = vpn_core.check_tun_privileges()
        if not priv_ok:
            raise RuntimeError(priv_msg)

        if not self.group_secret:
            raise RuntimeError(
                "Не задан секрет сети (group_secret). Перерегистрируйте устройство через Control-сервер."
            )

        self._log("[TUNNEL] Создание виртуального интерфейса...")
        tun = vpn_core.create_tun_interface(self.tun_name)
        self.tun = tun
        time.sleep(1.0)
        vpn_core.assign_ip_address(self.tun_name, f"{self.virtual_ip}/24")

        kex = FastPeerKeyExchange()
        replay_cache = ReplayCache()
        self._log("[CRYPTO] Сессионные ключи активированы.")

        virtual_ip = self.virtual_ip
        group_secret = self.group_secret

        def make_handshake(target_peer_vip: str = "*") -> bytes:
            return build_signed_handshake(
                magic=HANDSHAKE_MAGIC,
                local_vip=virtual_ip,
                target_peer_vip=target_peer_vip,
                pub_bytes=kex.pub_bytes,
                auth_key=derive_auth_key(group_secret, virtual_ip, target_peer_vip or "*"),
            )

        def auth_key_for_peer(peer_vip: str) -> bytes:
            return derive_auth_key(group_secret, virtual_ip, peer_vip)

        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(("0.0.0.0", "0"))
        try:
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
        except OSError:
            pass
        self.udp_sock = udp_sock

        def create_lan_socket():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", LAN_PORT))
            sock.settimeout(1.0)
            return sock

        local_ip = vpn_core.get_local_ip()
        self._log(f"[LAN] Локальный IP в сети: {local_ip}")

        lan_sock = create_lan_socket()
        self.lan_sock = lan_sock

        my_udp_port = udp_sock.getsockname()[1]
        stun_host, stun_port = self._resolve_stun_target()
        stun_target = (stun_host, stun_port)
        relay_ips = resolve_ipv4_set(stun_host, stun_port)
        stun_payload = {"public_key": self.public_key, "virtual_ip": virtual_ip}
        if self.group_id is not None:
            stun_payload["group_id"] = self.group_id
        if self.relay_ts is not None:
            stun_payload["relay_ts"] = self.relay_ts
        if self.relay_sig:
            stun_payload["relay_sig"] = self.relay_sig
        reg_packet = json.dumps(stun_payload).encode("utf-8")

        peers_lock = threading.Lock()
        vip_to_addr = {}
        vip_to_lan_addr = {}
        route_metrics = {}
        sessions_by_vip = {}
        sessions_by_sid = {}
        pending_by_vip = {}
        last_hsh_reply_ts = {}
        last_unknown_sid_hsh_ts = {}
        last_icmp_tx_log_ts = 0.0
        last_icmp_rx_log_ts = 0.0
        current_local_ip = local_ip
        last_reported_ext_addr = None

        def refresh_relay_ips():
            nonlocal relay_ips
            resolved = resolve_ipv4_set(stun_host, stun_port)
            if resolved:
                with peers_lock:
                    relay_ips = resolved

        def is_relay_socket_addr(addr: tuple) -> bool:
            if not addr or len(addr) < 2:
                return False
            if addr == stun_target:
                return True
            with peers_lock:
                r_ips = relay_ips
            return addr[0] in r_ips and int(addr[1]) == int(stun_port)

        def report_udp_addr_to_server(ext_addr: str | None, is_online: bool):
            if not self.public_key:
                return
            try:
                self._get_http().post(
                    f"{self.server_url}/devices/udp-addr",
                    json={"public_key": self.public_key, "udp_addr": ext_addr, "is_online": is_online},
                    timeout=3,
                )
            except Exception:
                pass

        def get_or_create_metrics_locked(peer_vip: str) -> RouteMetrics:
            m = route_metrics.get(peer_vip)
            if m is None:
                m = RouteMetrics()
                route_metrics[peer_vip] = m
            return m

        def build_route_stats_snapshot_locked(now_ts: float) -> dict:
            snap = {}
            all_vips = set(vip_to_lan_addr.keys()) | set(vip_to_addr.keys()) | set(sessions_by_vip.keys())
            for p_vip in all_vips:
                met = route_metrics.get(p_vip)
                lan_ep = vip_to_lan_addr.get(p_vip)
                dir_ep = vip_to_addr.get(p_vip)
                if lan_ep and lan_ep[1] != LAN_PORT and met and (now_ts - met.last_lan_rx) <= LAN_STALE_SEC:
                    mode = "LAN"
                elif dir_ep and met and (now_ts - met.last_p2p_rx) <= P2P_FRESH_SEC and met.missed_punches < 3:
                    mode = "P2P"
                else:
                    mode = "RELAY"
                snap[p_vip] = {
                    "mode": mode,
                    "rtt_ms": met.rtt_ms if met else None,
                    "has_session": p_vip in sessions_by_vip,
                }
            return snap

        def is_valid_lan_ip(ip_str: str, ref_local_ip: str | None = None) -> bool:
            eff_local = ref_local_ip if ref_local_ip is not None else current_local_ip
            if not ip_str or ip_str == eff_local or ip_str.startswith("127.") or ip_str.startswith("10.8."):
                return False
            parts = ip_str.split(".")
            if len(parts) != 4:
                return False
            try:
                o1, o2 = int(parts[0]), int(parts[1])
            except ValueError:
                return False
            if o1 == 192 and o2 == 168:
                return True
            if o1 == 10 and o2 != 8:
                return True
            if o1 == 172 and 16 <= o2 <= 31:
                return True
            return False

        def broadcast_targets(ref_local_ip: str):
            targets = [("<broadcast>", LAN_PORT)]
            parts = ref_local_ip.split(".")
            if len(parts) == 4 and ref_local_ip != "127.0.0.1":
                targets.append((f"{parts[0]}.{parts[1]}.{parts[2]}.255", LAN_PORT))
            return targets

        def choose_route_and_send(
            dst_ip: str, wire_pkt: bytes, now_ts: float, lan_snap: dict, direct_snap: dict, metrics_snap: dict
        ):
            lan_addr = lan_snap.get(dst_ip)
            m = metrics_snap.get(dst_ip)

            if lan_addr and lan_addr[1] != LAN_PORT and m and (now_ts - m.last_lan_rx) <= LAN_STALE_SEC:
                udp_sock.sendto(wire_pkt, lan_addr)
                return f"LAN:{lan_addr[0]}:{lan_addr[1]}"

            direct_addr = direct_snap.get(dst_ip)
            p2p_fresh = bool(direct_addr and m and (now_ts - m.last_p2p_rx) <= P2P_FRESH_SEC and m.missed_punches < 3)
            rtt_ok = m is None or m.rtt_ms is None or m.rtt_ms <= P2P_MAX_RTT_MS

            if p2p_fresh and rtt_ok:
                udp_sock.sendto(wire_pkt, direct_addr)
                return f"P2P:{direct_addr[0]}:{direct_addr[1]}"

            used_path = "RELAY"
            if direct_addr:
                try:
                    udp_sock.sendto(wire_pkt, direct_addr)
                    used_path = f"P2P+RELAY:{direct_addr[0]}:{direct_addr[1]}"
                except OSError:
                    pass

            if len(wire_pkt) <= 1380:
                try:
                    relay_pkt = RELAY_MAGIC + socket.inet_aton(dst_ip) + wire_pkt
                    udp_sock.sendto(relay_pkt, stun_target)
                except OSError:
                    pass
            return used_path

        def flush_pending_for_peer(peer_vip: str, sess: PeerSession, now_ts: float):
            with peers_lock:
                q = pending_by_vip.pop(peer_vip, None)
                lan_snap = dict(vip_to_lan_addr)
                direct_snap = dict(vip_to_addr)
                metrics_snap = dict(route_metrics)
            if not q:
                return
            for pkt, enqueued_ts in q:
                if (now_ts - enqueued_ts) > PENDING_PKT_TTL_SEC:
                    continue
                ct = sess.tx_crypto.transform(pkt)
                if ct and len(ct) <= 8192:
                    sess.tx_packets += 1
                    wire_pkt = SESSION_MAGIC + sess.sid + ct
                    choose_route_and_send(peer_vip, wire_pkt, now_ts, lan_snap, direct_snap, metrics_snap)

        def handle_handshake_packet(data: bytes, addr: tuple, from_relay: bool, now_ts: float, is_lan: bool = False):
            parsed = verify_and_parse_handshake(
                data=data,
                magic=HANDSHAKE_MAGIC,
                local_vip=virtual_ip,
                auth_key_resolver=auth_key_for_peer,
                replay_cache=replay_cache,
                now_mono=now_ts,
            )
            if not parsed:
                return

            peer_vip, peer_pub = parsed
            created_or_updated = False
            active_sess = None
            roaming_msg = None
            should_reply = False

            with peers_lock:
                ref_lip = current_local_ip
                met = get_or_create_metrics_locked(peer_vip)

                if is_lan and is_valid_lan_ip(addr[0], ref_lip):
                    existing_lan = vip_to_lan_addr.get(peer_vip)
                    if existing_lan is None or existing_lan[0] != addr[0]:
                        if addr[1] != LAN_PORT or existing_lan is None:
                            vip_to_lan_addr[peer_vip] = addr
                    elif addr[1] != LAN_PORT and existing_lan[1] == LAN_PORT:
                        vip_to_lan_addr[peer_vip] = addr
                    met.last_lan_rx = now_ts
                    met.last_p2p_rx = now_ts
                elif not from_relay and not addr[0].startswith("10.8."):
                    if is_valid_lan_ip(addr[0], ref_lip):
                        prev_lan = vip_to_lan_addr.get(peer_vip)
                        if addr[1] != LAN_PORT:
                            vip_to_lan_addr[peer_vip] = addr
                            if prev_lan != addr and prev_lan is not None and prev_lan[1] != addr[1]:
                                roaming_msg = f"[LAN-PORT] Обновлён порт LAN пира {peer_vip} -> {addr[0]}:{addr[1]}"
                        elif prev_lan is None:
                            vip_to_lan_addr[peer_vip] = addr
                        met.last_lan_rx = now_ts
                    else:
                        prev_direct = vip_to_addr.get(peer_vip)
                        if prev_direct != addr:
                            vip_to_addr[peer_vip] = addr
                            if prev_direct is not None and peer_vip not in vip_to_lan_addr:
                                roaming_msg = f"[ROAMING] Обновлён адрес пира {peer_vip} -> {addr[0]}:{addr[1]}"
                    met.last_p2p_rx = now_ts

                existing = sessions_by_vip.get(peer_vip)
                if existing is not None and existing.peer_pub == peer_pub:
                    active_sess = existing

            if roaming_msg:
                self._log(roaming_msg)

            if active_sess is None:
                try:
                    sid, tx_c, rx_c, punch_w, punch_ack_w = kex.derive_pair_crypto(
                        peer_pub, virtual_ip, peer_vip
                    )
                except Exception:
                    return

                with peers_lock:
                    existing_now = sessions_by_vip.get(peer_vip)
                    if existing_now is not None and existing_now.peer_pub == peer_pub:
                        active_sess = existing_now
                    else:
                        new_sess = PeerSession(
                            peer_vip, peer_pub, sid, tx_c, rx_c, punch_w, punch_ack_w, now_ts
                        )
                        if existing_now is not None:
                            new_sess.rotate_from(existing_now, now_ts)
                            sessions_by_sid[existing_now.sid] = new_sess
                        sessions_by_vip[peer_vip] = new_sess
                        sessions_by_sid[sid] = new_sess
                        active_sess = new_sess
                        created_or_updated = True
                        should_reply = True

            if created_or_updated:
                with peers_lock:
                    effective_ep = vip_to_lan_addr.get(peer_vip) or vip_to_addr.get(peer_vip) or addr
                self._log(f"[KEX] Установлена сессия с пиром {peer_vip} ({effective_ep[0]}:{effective_ep[1]})")
                flush_pending_for_peer(peer_vip, active_sess, now_ts)

            with peers_lock:
                last_rep = last_hsh_reply_ts.get(peer_vip, 0.0)
                if should_reply or (now_ts - last_rep) >= HANDSHAKE_REPLY_COOLDOWN_SEC:
                    last_hsh_reply_ts[peer_vip] = now_ts
                    do_send_reply = True
                else:
                    do_send_reply = False

            if do_send_reply:
                reply_pkt = make_handshake(peer_vip)
                try:
                    if is_lan:
                        udp_sock.sendto(reply_pkt, (addr[0], LAN_PORT))
                    elif from_relay:
                        udp_sock.sendto(RELAY_MAGIC + socket.inet_aton(peer_vip) + reply_pkt, stun_target)
                    else:
                        udp_sock.sendto(reply_pkt, addr)
                except OSError:
                    pass

        def send_stun(report_if_changed: bool = False):
            nonlocal last_reported_ext_addr
            refresh_relay_ips()
            try:
                udp_sock.sendto(reg_packet, stun_target)
            except Exception:
                return
            if not report_if_changed:
                return
            try:
                udp_sock.settimeout(0.4)
                data, addr = udp_sock.recvfrom(4096)
                if is_relay_socket_addr(addr):
                    stun_resp = json.loads(data.decode("utf-8"))
                    ext_addr = stun_resp.get("my_external_addr")
                    if ext_addr and ext_addr != last_reported_ext_addr:
                        last_reported_ext_addr = ext_addr
                        report_udp_addr_to_server(ext_addr, True)
            except Exception:
                pass
            finally:
                try:
                    udp_sock.setblocking(False)
                except Exception:
                    pass

        def send_handshake_to_peers(target_vip: str | None = None):
            now_ts = time.monotonic()
            with peers_lock:
                if target_vip:
                    addrs = set()
                    if target_vip in vip_to_lan_addr:
                        addrs.add(vip_to_lan_addr[target_vip])
                    if target_vip in vip_to_addr:
                        addrs.add(vip_to_addr[target_vip])
                    met = route_metrics.get(target_vip)
                    has_fresh_lan = bool(
                        target_vip in vip_to_lan_addr
                        and met
                        and (now_ts - met.last_lan_rx) <= LAN_STALE_SEC
                    )
                    has_sess = target_vip in sessions_by_vip
                else:
                    addrs = set(vip_to_addr.values()) | set(vip_to_lan_addr.values())
                    has_fresh_lan = False
                    has_sess = False
            pkt = make_handshake(target_vip or "*")
            for addr in addrs:
                try:
                    udp_sock.sendto(pkt, addr)
                except Exception:
                    pass
            if target_vip and (not addrs or not has_fresh_lan or not has_sess) and len(pkt) <= 1380:
                try:
                    udp_sock.sendto(RELAY_MAGIC + socket.inet_aton(target_vip) + pkt, stun_target)
                except Exception:
                    pass

        def send_punch_to_peers(now_ts: float | None = None):
            ts = now_ts if now_ts is not None else time.monotonic()
            with peers_lock:
                targets = list(vip_to_addr.items())
                sess_map = dict(sessions_by_vip)
                metrics_map = {vip: get_or_create_metrics_locked(vip) for vip, _ in targets}
            for vip, peer_addr in targets:
                sess = sess_map.get(vip)
                if not sess:
                    continue
                m = metrics_map.get(vip)
                if m:
                    if m.last_punch_sent_ts > 0 and (ts - m.last_p2p_rx) > 3.0:
                        m.missed_punches += 1
                    m.last_punch_sent_ts = ts
                try:
                    udp_sock.sendto(sess.punch_wire, peer_addr)
                except Exception:
                    pass

        def lan_discovery_loop():
            nonlocal current_local_ip, lan_sock
            while not self.stop_event.is_set() and self.tun:
                fresh_lip = vpn_core.get_local_ip()
                rebind_needed = False
                with peers_lock:
                    if fresh_lip != current_local_ip:
                        current_local_ip = fresh_lip
                        vip_to_lan_addr.clear()
                        rebind_needed = True
                    ref_lip = current_local_ip

                if rebind_needed:
                    self._log(f"[LAN] Сменён локальный IP узла: {fresh_lip}, пересинхронизация сети...")
                    try:
                        lan_sock.close()
                    except OSError:
                        pass
                    try:
                        lan_sock = create_lan_socket()
                        self.lan_sock = lan_sock
                    except OSError as e:
                        self._log(f"[LAN-WARN] Пересоздание lan_sock: {e}")
                    send_stun(report_if_changed=True)
                    send_handshake_to_peers()

                bcast_hsh = make_handshake("*")
                for b_addr in broadcast_targets(ref_lip):
                    try:
                        lan_sock.sendto(bcast_hsh, b_addr)
                    except OSError:
                        pass

                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline and not self.stop_event.is_set():
                    try:
                        data, addr = lan_sock.recvfrom(1024)
                    except (socket.timeout, OSError):
                        break

                    with peers_lock:
                        ref_lip = current_local_ip

                    if addr[0] == ref_lip or not is_valid_lan_ip(addr[0], ref_lip):
                        continue

                    now_ts = time.monotonic()
                    if data.startswith(HANDSHAKE_MAGIC):
                        handle_handshake_packet(data, addr, False, now_ts, is_lan=True)

                self.stop_event.wait(2.0)

            try:
                lan_sock.close()
            except OSError:
                pass

        refresh_relay_ips()
        send_stun()
        self._log(
            f"[UDP] STUN-запрос отправлен на {stun_target[0]}:{stun_target[1]} (локальный порт {my_udp_port})..."
        )
        udp_sock.settimeout(2.0)
        try:
            data, _ = udp_sock.recvfrom(4096)
            stun_resp = json.loads(data.decode("utf-8"))
            ext_addr = stun_resp.get("my_external_addr")
            if ext_addr:
                self._log(f"[SUCCESS] Внешний WAN-адрес: {ext_addr}")
                last_reported_ext_addr = ext_addr
                report_udp_addr_to_server(ext_addr, True)
        except socket.timeout:
            self._log(f"[WARNING] Ответ от STUN не получен по таймауту (порт {stun_port}/UDP).")
            report_udp_addr_to_server(f"0.0.0.0:{my_udp_port}", True)
        except Exception as e:
            self._log(f"[WARNING] Ошибка чтения ответа STUN: {e}")

        http = self._get_http()

        def refresh_peers_map():
            try:
                resp_peers = http.get(
                    f"{self.server_url}/devices/peers",
                    params={"public_key": self.public_key},
                    timeout=4,
                )
                if resp_peers.status_code == 200:
                    server_vips = set()
                    server_addrs = {}
                    offline_vips = set()
                    changed_logs = []
                    for p in resp_peers.json():
                        p_vip = p.get("virtual_ip")
                        if not p_vip:
                            continue
                        server_vips.add(p_vip)
                        p_online = bool(p.get("is_online", False))
                        p_udp = p.get("udp_addr")
                        if p_udp and ":" in p_udp:
                            ip, port = p_udp.rsplit(":", 1)
                            server_addrs[p_vip] = (ip, int(port))
                        elif not p_online:
                            offline_vips.add(p_vip)

                    now_ts = time.monotonic()
                    with peers_lock:
                        ref_lip = current_local_ip
                        current_lan = dict(vip_to_lan_addr)
                        for stale_vip in [v for v in vip_to_addr if v not in server_vips or v in offline_vips]:
                            vip_to_addr.pop(stale_vip, None)

                        for p_vip, endpoint in server_addrs.items():
                            if p_vip in current_lan and is_valid_lan_ip(current_lan[p_vip][0], ref_lip):
                                continue
                            met = get_or_create_metrics_locked(p_vip)
                            existing_ep = vip_to_addr.get(p_vip)
                            p2p_recent = (now_ts - met.last_p2p_rx) <= P2P_FRESH_SEC and met.missed_punches < 3
                            if existing_ep and p2p_recent and existing_ep != endpoint:
                                continue
                            vip_to_addr[p_vip] = endpoint
                            if existing_ep != endpoint:
                                changed_logs.append(
                                    f"[PEER] Актуальный WAN-адрес пира {p_vip}: {endpoint[0]}:{endpoint[1]}"
                                )
                    for msg in changed_logs:
                        self._log(msg)
            except Exception as e:
                self._log(f"[PEERS-ERR] {e}")

        refresh_peers_map()
        send_handshake_to_peers()
        send_punch_to_peers()
        with peers_lock:
            if not vip_to_addr and not vip_to_lan_addr:
                self._log("[WARNING] Активных пиров пока нет. Ожидание...")

        def maintenance_loop():
            tick = 0
            while not self.stop_event.is_set() and self.tun:
                now_ts = time.monotonic()
                rekey_needed = False
                dropped_lan = []
                punch_targets = []

                with peers_lock:
                    expired_lan = [
                        vip
                        for vip, _ in vip_to_lan_addr.items()
                        if (now_ts - get_or_create_metrics_locked(vip).last_lan_rx) > LAN_STALE_SEC
                    ]
                    for e_vip in expired_lan:
                        vip_to_lan_addr.pop(e_vip, None)
                        dropped_lan.append(e_vip)

                    stale_vips = []
                    for vip, sess in list(sessions_by_vip.items()):
                        met = route_metrics.get(vip)
                        last_rx = max(met.last_p2p_rx if met else 0.0, met.last_lan_rx if met else 0.0)
                        if last_rx > 0.0 and (now_ts - last_rx) > PEER_SESSION_IDLE_SEC:
                            stale_vips.append((vip, sess))
                            continue

                        if sess.prev_rx_crypto is not None and now_ts > sess.prev_rx_until:
                            if sess.prev_sid in sessions_by_sid and sessions_by_sid[sess.prev_sid] is sess:
                                sessions_by_sid.pop(sess.prev_sid, None)
                            sess.prev_rx_crypto = None
                            sess.prev_sid = None
                        if (now_ts - sess.created_at) >= REKEY_INTERVAL_SEC or sess.tx_packets >= REKEY_MAX_PACKETS:
                            rekey_needed = True

                    for s_vip, s_sess in stale_vips:
                        sessions_by_vip.pop(s_vip, None)
                        vip_to_addr.pop(s_vip, None)
                        vip_to_lan_addr.pop(s_vip, None)
                        route_metrics.pop(s_vip, None)
                        pending_by_vip.pop(s_vip, None)
                        if sessions_by_sid.get(s_sess.sid) is s_sess:
                            sessions_by_sid.pop(s_sess.sid, None)
                        if s_sess.prev_sid and sessions_by_sid.get(s_sess.prev_sid) is s_sess:
                            sessions_by_sid.pop(s_sess.prev_sid, None)

                    missing_sess_vips = [
                        vip for vip in (set(vip_to_lan_addr.keys()) | set(vip_to_addr.keys())) if vip not in sessions_by_vip
                    ]

                    for vip, addr in vip_to_addr.items():
                        met = get_or_create_metrics_locked(vip)
                        sess = sessions_by_vip.get(vip)
                        if sess and vip not in vip_to_lan_addr:
                            if (now_ts - met.last_p2p_rx) > 3.0 or met.missed_punches > 0:
                                punch_targets.append((vip, addr, sess.punch_wire, met))

                    stats_snap = build_route_stats_snapshot_locked(now_ts)

                self._on_route_stats(stats_snap)

                for d_vip in dropped_lan:
                    self._log(f"[LAN-TIMEOUT] LAN-маршрут для {d_vip} сброшен, переход на P2P/Relay.")

                if rekey_needed:
                    kex.regenerate()
                    self._log("[REKEY] Обновлён эфемерный ключ узла, рассылка нового рукопожатия...")
                    send_handshake_to_peers()

                for m_vip in missing_sess_vips:
                    send_handshake_to_peers(m_vip)

                for _, peer_addr, p_wire, met in punch_targets:
                    with peers_lock:
                        if met.last_punch_sent_ts > 0 and (now_ts - met.last_p2p_rx) > 3.0:
                            met.missed_punches += 1
                        met.last_punch_sent_ts = now_ts
                    try:
                        udp_sock.sendto(p_wire, peer_addr)
                    except Exception:
                        pass

                if tick % 4 == 0:
                    refresh_peers_map()
                if tick % 5 == 0:
                    send_stun(report_if_changed=True)
                tick += 1
                self.stop_event.wait(1.5)

        def tun_to_udp():
            nonlocal last_icmp_tx_log_ts
            now_fn = time.monotonic
            read_batch_fn = getattr(tun, "read_batch", None)
            header_len = len(SESSION_MAGIC) + 4

            while not self.stop_event.is_set() and self.tun:
                try:
                    batch = read_batch_fn(256) if callable(read_batch_fn) else ([tun.read()] if tun else [])
                    if not batch:
                        time.sleep(0.002)
                        continue

                    with peers_lock:
                        lan_snap = dict(vip_to_lan_addr)
                        direct_snap = dict(vip_to_addr)
                        metrics_snap = dict(route_metrics)
                        sess_snap = dict(sessions_by_vip)

                    now_ts = now_fn()
                    need_handshake_vips = set()
                    grouped_by_dst = {}

                    for packet in batch:
                        if not packet or len(packet) < 20:
                            continue
                        if ((packet[0] >> 4) & 0x0F) != 4:
                            continue
                        dst_ip = socket.inet_ntoa(packet[16:20])
                        if dst_ip == "255.255.255.255" or dst_ip.endswith(".255"):
                            continue
                        first_octet = int(dst_ip.split(".", 1)[0])
                        if 224 <= first_octet <= 239:
                            continue

                        sess = sess_snap.get(dst_ip)
                        if not sess:
                            need_handshake_vips.add(dst_ip)
                            with peers_lock:
                                q = pending_by_vip.get(dst_ip)
                                if q is None:
                                    q = deque(maxlen=PENDING_PKTS_PER_PEER)
                                    pending_by_vip[dst_ip] = q
                                q.append((packet, now_ts))
                            continue

                        grouped_by_dst.setdefault(dst_ip, (sess, []))[1].append(packet)

                    for h_vip in need_handshake_vips:
                        send_handshake_to_peers(h_vip)

                    for dst_ip, (sess, pkts) in grouped_by_dst.items():
                        if not pkts:
                            continue
                        tx_batch_fn = getattr(sess.tx_crypto, "transform_batch", None)
                        cipher_list = (
                            tx_batch_fn(pkts)
                            if callable(tx_batch_fn) and len(pkts) > 3
                            else [sess.tx_crypto.transform(p) for p in pkts]
                        )
                        prefix = SESSION_MAGIC + sess.sid
                        sent_count = 0
                        last_route = "NONE"
                        for plain_p, ct in zip(pkts, cipher_list):
                            if not ct or (len(ct) + header_len) > 8192:
                                continue
                            wire_pkt = prefix + ct
                            last_route = choose_route_and_send(
                                dst_ip, wire_pkt, now_ts, lan_snap, direct_snap, metrics_snap
                            )
                            sent_count += 1
                            if is_icmp_ipv4(plain_p) and (now_ts - last_icmp_tx_log_ts) >= 2.0:
                                last_icmp_tx_log_ts = now_ts
                        if sent_count:
                            sess.tx_packets += sent_count
                except OSError as e:
                    self._log(f"[TUN->UDP WARN] {e}")
                    if self.stop_event.is_set():
                        break
                    time.sleep(0.002)
                except Exception as e:
                    self._log(f"[TUN->UDP ERR] {e}")
                    break

        def udp_to_tun():
            nonlocal last_icmp_rx_log_ts
            now_fn = time.monotonic
            udp_sock.setblocking(False)
            magic_len = len(SESSION_MAGIC)

            while not self.stop_event.is_set() and self.tun:
                try:
                    readable, _, _ = select.select([udp_sock], [], [], 0.002)
                    if not readable:
                        continue

                    raw_items = []
                    for _ in range(256):
                        try:
                            data, addr = udp_sock.recvfrom(65535)
                        except (BlockingIOError, socket.timeout):
                            break

                        from_relay = False
                        if is_relay_socket_addr(addr):
                            if data.startswith(RELAY_MAGIC):
                                data = data[len(RELAY_MAGIC) :]
                                from_relay = True
                            else:
                                from_relay = True
                        raw_items.append((data, addr, from_relay))

                    if not raw_items:
                        continue

                    now_ts = now_fn()
                    with peers_lock:
                        sid_snap = dict(sessions_by_sid)
                        lan_snap = dict(vip_to_lan_addr)
                        ref_lip = current_local_ip

                    unknown_sid_addrs = set()
                    decoded_by_sess = {}

                    for data, addr, from_relay in raw_items:
                        if data.startswith(HANDSHAKE_MAGIC):
                            handle_handshake_packet(data, addr, from_relay, now_ts, is_lan=False)
                            continue

                        if not data.startswith(SESSION_MAGIC) or len(data) < magic_len + 4 + len(PUNCH_MAGIC):
                            continue

                        sid = data[magic_len : magic_len + 4]
                        sess = sid_snap.get(sid)
                        if not sess:
                            unknown_sid_addrs.add(addr)
                            continue

                        if sess.sid == sid:
                            crypto_to_use = sess.rx_crypto
                        elif sess.prev_sid == sid and sess.prev_rx_crypto is not None and now_ts <= sess.prev_rx_until:
                            crypto_to_use = sess.prev_rx_crypto
                        else:
                            unknown_sid_addrs.add(addr)
                            continue

                        ct = data[magic_len + 4 :]
                        decoded_by_sess.setdefault((sess.peer_vip, id(crypto_to_use)), (sess, crypto_to_use, []))[2].append(
                            (ct, addr, from_relay)
                        )

                    hsh_pkt = make_handshake("*")
                    with peers_lock:
                        for u_addr in unknown_sid_addrs:
                            last_u = last_unknown_sid_hsh_ts.get(u_addr, 0.0)
                            if (now_ts - last_u) >= HANDSHAKE_REPLY_COOLDOWN_SEC:
                                last_unknown_sid_hsh_ts[u_addr] = now_ts
                                try:
                                    udp_sock.sendto(hsh_pkt, u_addr)
                                except OSError:
                                    pass

                    roaming_logs = []
                    for (peer_vip, _), (sess, rx_c, items) in decoded_by_sess.items():
                        if not items:
                            continue
                        cipher_list = [x[0] for x in items]
                        rx_batch_fn = getattr(rx_c, "transform_batch", None)
                        plain_list = (
                            rx_batch_fn(cipher_list)
                            if callable(rx_batch_fn) and len(cipher_list) > 3
                            else [rx_c.transform(c) for c in cipher_list]
                        )

                        for (_, addr, from_relay), decrypted in zip(items, plain_list):
                            if not decrypted:
                                continue

                            is_lan_source = (
                                lan_snap.get(peer_vip) == addr and is_valid_lan_ip(addr[0], ref_lip)
                            ) or any(ep == addr and is_valid_lan_ip(ep[0], ref_lip) for ep in lan_snap.values())

                            if decrypted == PUNCH_MAGIC:
                                with peers_lock:
                                    met = get_or_create_metrics_locked(peer_vip)
                                    if is_lan_source:
                                        met.last_lan_rx = now_ts
                                    if not from_relay or is_lan_source:
                                        met.last_p2p_rx = now_ts
                                        met.missed_punches = 0
                                        if (
                                            not is_lan_source
                                            and not addr[0].startswith("10.8.")
                                            and peer_vip not in vip_to_lan_addr
                                        ):
                                            prev_p = vip_to_addr.get(peer_vip)
                                            if prev_p != addr:
                                                vip_to_addr[peer_vip] = addr
                                                if prev_p is not None:
                                                    roaming_logs.append(
                                                        f"[ROAMING-PUNCH] Обновлён адрес пира {peer_vip} -> {addr[0]}:{addr[1]}"
                                                    )
                                try:
                                    if from_relay and not is_lan_source:
                                        udp_sock.sendto(
                                            RELAY_MAGIC + socket.inet_aton(peer_vip) + sess.punch_ack_wire, stun_target
                                        )
                                    else:
                                        udp_sock.sendto(sess.punch_ack_wire, addr)
                                except OSError:
                                    pass
                                continue

                            if decrypted == PUNCH_ACK_MAGIC:
                                with peers_lock:
                                    met = get_or_create_metrics_locked(peer_vip)
                                    if is_lan_source:
                                        met.last_lan_rx = now_ts
                                    if not from_relay or is_lan_source:
                                        met.last_p2p_rx = now_ts
                                        if met.last_punch_sent_ts > 0:
                                            met.record_rtt((now_ts - met.last_punch_sent_ts) * 1000.0)
                                continue

                            if len(decrypted) < 20:
                                continue
                            src_ip, dst_ip = parse_ipv4_addrs(decrypted)
                            if not src_ip or not dst_ip or src_ip != peer_vip:
                                continue

                            with peers_lock:
                                met = get_or_create_metrics_locked(src_ip)
                                if is_lan_source:
                                    met.last_lan_rx = now_ts
                                if not from_relay or is_lan_source:
                                    met.last_p2p_rx = now_ts
                                    met.missed_punches = 0
                                    if (
                                        not is_lan_source
                                        and not addr[0].startswith("10.8.")
                                        and src_ip not in vip_to_lan_addr
                                    ):
                                        old_addr = vip_to_addr.get(src_ip)
                                        if old_addr != addr:
                                            vip_to_addr[src_ip] = addr
                                            if old_addr is not None:
                                                roaming_logs.append(
                                                    f"[ROAMING] Обновлён адрес пира {src_ip} -> {addr[0]}:{addr[1]}"
                                                )

                            if is_icmp_ipv4(decrypted) and (now_ts - last_icmp_rx_log_ts) >= 2.0:
                                last_icmp_rx_log_ts = now_ts

                            if self.tun and not self.stop_event.is_set():
                                tun.write(decrypted)

                    for r_msg in roaming_logs:
                        self._log(r_msg)
                except Exception as e:
                    self._log(f"[UDP->TUN ERR] {e}")
                    break

        self._threads = []
        for idx, target_fn in enumerate((maintenance_loop, lan_discovery_loop, tun_to_udp, udp_to_tun)):
            t = threading.Thread(target=target_fn, name=f"vpn-{target_fn.__name__}-{idx}", daemon=True)
            t.start()
            self._threads.append(t)

        self._log("[SUCCESS] Туннель поднят!")

    def wait(self):
        while not self.stop_event.is_set() and self.tun:
            self.stop_event.wait(0.5)
        for t in self._threads:
            t.join(timeout=1.0)

    def stop(self, notify_server: bool = True):
        self.stop_event.set()
        if notify_server and self.public_key:
            try:
                self._get_http().post(
                    f"{self.server_url}/devices/udp-addr",
                    json={"public_key": self.public_key, "udp_addr": None, "is_online": False},
                    timeout=3,
                )
            except Exception:
                pass

        for sock in (self.udp_sock, self.lan_sock):
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
        self.udp_sock = None
        self.lan_sock = None

        if self.tun:
            try:
                if hasattr(self.tun, "close"):
                    self.tun.close()
                elif hasattr(self.tun, "tun"):
                    self.tun.tun.close()
            except Exception as e:
                self._log(f"[WARNING] Ошибка при закрытии интерфейса: {e}")
            self.tun = None
