import ctypes
import logging
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path

logging.basicConfig(level=logging.INFO, format='[CLIENT] %(asctime)s - %(message)s')


def get_bundle_dir() -> Path:
    """Возвращает каталог со встроенными ресурсами/библиотеками."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def _find_native_lib_path() -> str | None:
    here = Path(__file__).resolve().parent
    bundle = get_bundle_dir()
    if platform.system() == "Windows":
        names = ("kuz_ctr.dll",)
    else:
        names = ("kuz_ctr.so",)

    search_dirs = [
        bundle,
        bundle / "client" / "core",
        here,
        here.parent,
        here.parent.parent,
        Path.cwd(),
    ]
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        search_dirs = [exe_dir, exe_dir / "client" / "core"] + search_dirs

    for folder in search_dirs:
        for name in names:
            candidate = folder / name
            if candidate.is_file():
                return str(candidate)
    return None


def _find_wintun_dll_path() -> str:
    here = Path(__file__).resolve().parent
    bundle = get_bundle_dir()
    search_dirs = [
        bundle,
        bundle / "client" / "core",
        here,
        here.parent,
        here.parent.parent,
        Path.cwd(),
    ]
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        search_dirs = [exe_dir, exe_dir / "client" / "core"] + search_dirs

    for folder in search_dirs:
        candidate = folder / "wintun.dll"
        if candidate.is_file():
            return str(candidate)

    raise FileNotFoundError(
        "Файл 'wintun.dll' не найден."
    )


def check_tun_privileges() -> tuple[bool, str]:
    """Проверяет наличие прав для создания TUN-интерфейса и настройки IP/MTU."""
    system = platform.system()
    if system == "Windows":
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
        if not is_admin:
            return (
                False,
                "Для создания Wintun-интерфейса и настройки IP/MTU в Windows нужны права Администратора. "
                "Перезапустите клиент от имени Администратора.",
            )
        return True, "Права Администратора Windows подтверждены."

    euid = getattr(os, "geteuid", lambda: -1)()
    if euid == 0:
        return True, "Запуск от root (полные сетевые права)."

    has_cap = False
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    eff = int(line.split(":", 1)[1].strip(), 16)
                    has_cap = bool(eff & (1 << 12))  # CAP_NET_ADMIN = 12
                    break
    except OSError:
        pass

    tun_writable = os.access("/dev/net/tun", os.R_OK | os.W_OK)
    if not (has_cap and tun_writable):
        return (
            False,
            "Недостаточно прав для TUN/IP в Linux (нужен root или CAP_NET_ADMIN и доступ к /dev/net/tun). "
            "Выдайте capability: sudo setcap cap_net_admin+ep $(which python3) или запустите через sudo.",
        )
    return True, "CAP_NET_ADMIN и доступ к /dev/net/tun подтверждены."


# =====================================================================
# 1. КРИПТОГРАФИЯ: Кузнечик-CTR (Нативный модуль на C через ctypes)
# =====================================================================
class _U128(ctypes.Structure):
    _fields_ = [
        ("lo", ctypes.c_uint64),
        ("hi", ctypes.c_uint64),
    ]


class _KuzCtx(ctypes.Structure):
    _fields_ = [
        ("rk", _U128 * 10),
        ("iv_lo", ctypes.c_uint64),
    ]


def _load_native_kuz():
    path = _find_native_lib_path()
    if path:
        lib = ctypes.CDLL(path)
        lib.kuz_init_ctx.argtypes = [
            ctypes.POINTER(_KuzCtx),
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        lib.kuz_init_ctx.restype = None

        lib.kuz_ctr_transform.argtypes = [
            ctypes.POINTER(_KuzCtx),
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        lib.kuz_ctr_transform.restype = None

        if hasattr(lib, "kuz_ctr_transform_batch"):
            lib.kuz_ctr_transform_batch.argtypes = [
                ctypes.POINTER(_KuzCtx),
                ctypes.c_char_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.c_size_t,
            ]
            lib.kuz_ctr_transform_batch.restype = None

        if hasattr(lib, "kuz_encrypt_block"):
            lib.kuz_encrypt_block.argtypes = [
                ctypes.POINTER(_KuzCtx),
                ctypes.c_char_p,
                ctypes.c_void_p,
            ]
            lib.kuz_encrypt_block.restype = None

        return lib

    raise FileNotFoundError(
        "Не найдена библиотека kuz_ctr (kuz_ctr.dll / kuz_ctr.so)."
        "Соберите её из kuz_ctr.c перед запуском."
    )


_NATIVE_KUZ_LIB = _load_native_kuz()


class GostCrypto:
    def __init__(self, key: bytes, iv: bytes):
        if len(key) != 32 or len(iv) != 8:
            raise ValueError("Для Кузнечик-CTR ключ должен быть 32 байта, IV — 8 байт!")

        self.key = key
        self.iv = iv
        self._lib = _NATIVE_KUZ_LIB
        self._local = threading.local()

        ctx = _KuzCtx()
        self._lib.kuz_init_ctx(
            ctypes.byref(ctx),
            ctypes.c_char_p(self.key),
            ctypes.c_char_p(self.iv),
        )
        self._ctx = ctx

    def _get_out_buf(self, size: int):
        buf = getattr(self._local, "buf", None)
        buf_size = getattr(self._local, "buf_size", 0)
        if buf is None or buf_size < size:
            alloc_size = max(size, 131072)
            buf = ctypes.create_string_buffer(alloc_size)
            self._local.buf = buf
            self._local.buf_size = alloc_size
        return buf

    def transform(self, data: bytes) -> bytes:
        if not data:
            return b""
        n = len(data)
        out_buf = self._get_out_buf(n)
        self._lib.kuz_ctr_transform(
            ctypes.byref(self._ctx),
            ctypes.c_char_p(data),
            out_buf,
            ctypes.c_size_t(n),
        )
        return ctypes.string_at(out_buf, n)

    def transform_batch(self, packets: list) -> list:
        if not packets:
            return []
        count = len(packets)
        if count <= 3 or not hasattr(self._lib, "kuz_ctr_transform_batch"):
            return [self.transform(pkt) if pkt else b"" for pkt in packets]

        offsets = (ctypes.c_size_t * count)()
        lengths = (ctypes.c_size_t * count)()
        total_len = 0
        chunks = []

        for idx, pkt in enumerate(packets):
            if pkt:
                plen = len(pkt)
                offsets[idx] = total_len
                lengths[idx] = plen
                chunks.append(pkt)
                total_len += plen
            else:
                offsets[idx] = total_len
                lengths[idx] = 0

        if total_len == 0:
            return [b"" for _ in packets]

        flat_src = b"".join(chunks)
        out_buf = self._get_out_buf(total_len)
        self._lib.kuz_ctr_transform_batch(
            ctypes.byref(self._ctx),
            ctypes.c_char_p(flat_src),
            out_buf,
            offsets,
            lengths,
            ctypes.c_size_t(count),
        )

        result = []
        base_ptr = ctypes.addressof(out_buf)
        for idx in range(count):
            plen = lengths[idx]
            if plen == 0:
                result.append(b"")
            else:
                result.append(ctypes.string_at(base_ptr + offsets[idx], plen))
        return result

    def encrypt_block(self, block16: bytes) -> bytes:
        if not hasattr(self._lib, "kuz_encrypt_block"):
            raise AttributeError("В библиотеке отсутствует символ kuz_encrypt_block")
        if not isinstance(block16, (bytes, bytearray)) or len(block16) != 16:
            raise ValueError("block16 должен быть байтовой строкой длиной ровно 16 байт")

        out_buf = self._get_out_buf(16)
        self._lib.kuz_encrypt_block(
            ctypes.byref(self._ctx),
            ctypes.c_char_p(bytes(block16)),
            out_buf,
        )
        return ctypes.string_at(out_buf, 16)


# =====================================================================
# 2. АВТОМАТИЧЕСКОЕ НАЗНАЧЕНИЕ IP-АДРЕСА И МАСКИ
# =====================================================================
def get_local_ip():
    """Определяет предпочтительный локальный IPv4-адрес узла в LAN (избегая 172.17/172.18 и 10.8.x.x)."""
    candidates = []

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_DGRAM):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and not ip.startswith("10.8.") and ip not in candidates:
                candidates.append(ip)
    except Exception:
        pass

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        primary_ip = s.getsockname()[0]
        if primary_ip and not primary_ip.startswith("127.") and not primary_ip.startswith("10.8."):
            if primary_ip in candidates:
                candidates.remove(primary_ip)
            candidates.insert(0, primary_ip)
    except Exception:
        pass
    finally:
        s.close()

    for ip in candidates:
        if ip.startswith("192.168."):
            return ip

    for ip in candidates:
        if ip.startswith("10.") and not ip.startswith("10.8."):
            return ip

    for ip in candidates:
        parts = ip.split(".")
        if len(parts) == 4 and parts[0] == "172":
            try:
                o2 = int(parts[1])
            except ValueError:
                continue
            if 16 <= o2 <= 31 and o2 not in (17, 18):
                return ip

    for ip in candidates:
        if ip.startswith("172."):
            return ip

    return '127.0.0.1'


def assign_ip_address(interface_name: str, ip_cidr: str):
    """
    Автоматически назначает IP-адрес сетевому адаптеру.
    """
    try:
        ip_addr = ip_cidr.split('/')[0]
        prefix = int(ip_cidr.split('/')[1]) if '/' in ip_cidr else 24
    except Exception:
        raise ValueError("Неверный формат IP. Используйте формат: 10.0.0.1/24")

    system = platform.system()

    if system == "Windows":
        mask_int = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        netmask = f"{(mask_int >> 24) & 0xFF}.{(mask_int >> 16) & 0xFF}.{(mask_int >> 8) & 0xFF}.{mask_int & 0xFF}"

        cmd = f'netsh interface ipv4 set address name="{interface_name}" static {ip_addr} {netmask}'
        logging.info(f"Настройка IP: {cmd}")
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

        if result.returncode != 0:
            err_detail = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(
                f"Ошибка назначения IP через netsh ({err_detail}). "
                "Убедитесь, что клиент запущен ОТ ИМЕНИ АДМИНИСТРАТОРА!"
            )

        mtu_res = subprocess.run(
            f'netsh interface ipv4 set subinterface "{interface_name}" mtu=1320 store=active',
            shell=True,
            capture_output=True,
            text=True,
        )
        if mtu_res.returncode != 0:
            logging.warning(f"Не удалось задать MTU 1320 для '{interface_name}': {(mtu_res.stderr or mtu_res.stdout).strip()}")

        time.sleep(0.5)
        logging.info(f"Успешно назначен IP {ip_addr}/{netmask} (MTU 1320) для адаптера '{interface_name}'")

    else:
        cmd_addr = f"ip addr replace {ip_cidr} dev {interface_name}"
        cmd_up = f"ip link set dev {interface_name} up"

        logging.info(f"Настройка IP: {cmd_addr}")
        subprocess.run(cmd_addr, shell=True, check=True)
        subprocess.run(cmd_up, shell=True, check=True)
        logging.info(f"Интерфейс '{interface_name}' поднят с IP {ip_cidr}")


# =====================================================================
# 3. АДАПТЕРЫ Виртуального Сетевого Интерфейса (TUN) для Windows и Linux
# =====================================================================
class WindowsTunNative:
    def __init__(self, interface_name="VPN0"):
        dll_path = _find_wintun_dll_path()

        try:
            self.wintun = ctypes.CDLL(dll_path)
        except Exception as e:
            raise RuntimeError(f"Не удалось загрузить wintun.dll ({dll_path}): {e}")

        self.wintun.WintunCreateAdapter.restype = ctypes.c_void_p
        self.wintun.WintunCreateAdapter.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]

        self.wintun.WintunStartSession.restype = ctypes.c_void_p
        self.wintun.WintunStartSession.argtypes = [ctypes.c_void_p, wintypes.DWORD]

        self.wintun.WintunAllocateSendPacket.restype = ctypes.POINTER(ctypes.c_ubyte)
        self.wintun.WintunAllocateSendPacket.argtypes = [ctypes.c_void_p, wintypes.DWORD]

        self.wintun.WintunSendPacket.restype = wintypes.BOOL
        self.wintun.WintunSendPacket.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        self.wintun.WintunReceivePacket.restype = ctypes.POINTER(ctypes.c_ubyte)
        self.wintun.WintunReceivePacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]

        self.wintun.WintunReleaseReceivePacket.restype = None
        self.wintun.WintunReleaseReceivePacket.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        GUID_NULL = (ctypes.c_ubyte * 16)()
        self.adapter = self.wintun.WintunCreateAdapter(interface_name, "PythonVPN", GUID_NULL)
        if not self.adapter:
            raise RuntimeError("Ошибка создания Wintun-адаптера. Запустите скрипт ОТ ИМЕНИ АДМИНИСТРАТОРА!")

        self.session = self.wintun.WintunStartSession(self.adapter, 0x2000000)
        if not self.session:
            raise RuntimeError("Не удалось инициализировать сессию обмена Wintun")

        self.wintun.WintunEndSession.restype = None
        self.wintun.WintunEndSession.argtypes = [ctypes.c_void_p]

        self.wintun.WintunCloseAdapter.restype = None
        self.wintun.WintunCloseAdapter.argtypes = [ctypes.c_void_p]

        logging.info(f"Виртуальный адаптер '{interface_name}' успешно создан (буфер 32 МБ).")

    def read(self) -> bytes:
        packet_len = wintypes.DWORD(0)
        while True:
            ptr = self.wintun.WintunReceivePacket(self.session, ctypes.byref(packet_len))
            if ptr:
                data = ctypes.string_at(ptr, packet_len.value)
                self.wintun.WintunReleaseReceivePacket(self.session, ptr)
                return data
            time.sleep(0.001)

    def read_batch(self, max_packets: int = 128) -> list:
        packets = []
        packet_len = wintypes.DWORD(0)
        for _ in range(max_packets):
            ptr = self.wintun.WintunReceivePacket(self.session, ctypes.byref(packet_len))
            if not ptr:
                break
            data = ctypes.string_at(ptr, packet_len.value)
            self.wintun.WintunReleaseReceivePacket(self.session, ptr)
            if data:
                packets.append(data)
        return packets

    def write(self, packet: bytes):
        if not packet:
            return
        plen = len(packet)
        ptr = self.wintun.WintunAllocateSendPacket(self.session, plen)
        if ptr:
            ctypes.memmove(ptr, packet, plen)
            self.wintun.WintunSendPacket(self.session, ptr)

    def close(self):
        """Корректно завершает сессию и закрывает Wintun-адаптер в системе."""
        try:
            if hasattr(self, 'wintun') and self.wintun:
                if hasattr(self, 'session') and self.session:
                    try:
                        self.wintun.WintunEndSession(self.session)
                    except Exception:
                        pass
                    self.session = None

                if hasattr(self, 'adapter') and self.adapter:
                    try:
                        self.wintun.WintunCloseAdapter(self.adapter)
                    except Exception:
                        pass
                    self.adapter = None
            logging.info("Wintun-адаптер успешно закрыт.")
        except Exception as e:
            logging.warning(f"Ошибка при закрытии Wintun: {e}")


class LinuxTunNative:
    def __init__(self, interface_name="tun0"):
        import fcntl
        import struct

        TUNSETIFF = 0x400454ca
        IFF_TUN = 0x0001
        IFF_NO_PI = 0x1000

        self.tun = open('/dev/net/tun', 'r+b', buffering=0)
        ifr = struct.pack('16sH', interface_name.encode('utf-8'), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(self.tun, TUNSETIFF, ifr)
        logging.info(f"Виртуальный интерфейс '{interface_name}' успешно создан.")

    def read(self) -> bytes:
        return os.read(self.tun.fileno(), 2048)

    def write(self, packet: bytes):
        return os.write(self.tun.fileno(), packet)

    def close(self):
        """Корректно закрывает дескриптор TUN-интерфейса в Linux."""
        try:
            if hasattr(self, 'tun') and self.tun:
                self.tun.close()
                self.tun = None
            logging.info("TUN-интерфейс успешно закрыт.")
        except Exception as e:
            logging.warning(f"Ошибка при закрытии TUN: {e}")


def create_tun_interface(dev_name):
    if platform.system() == "Windows":
        return WindowsTunNative(dev_name)
    return LinuxTunNative(dev_name)