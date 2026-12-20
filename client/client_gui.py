import json
import os
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, urlunparse
import requests
from PyQt6.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
EXE_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
PROJECT_ROOT = Path(__file__).resolve().parent.parent

for _path in (EXE_DIR, BUNDLE_DIR, BUNDLE_DIR / "client" / "core", Path(__file__).resolve().parent, PROJECT_ROOT):
    _path_str = str(_path)
    if _path_str not in sys.path:
        sys.path.insert(0, _path_str)

import client.core.vpn_core as vpn_core
from client.core.mesh_engine import MeshTunnelEngine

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


def get_config_path() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "device_config.json"
    return Path(__file__).resolve().parent / "device_config.json"


class VPNWorker(QThread):
    log_signal = pyqtSignal(str)
    auth_result_signal = pyqtSignal(bool, dict)
    groups_ready_signal = pyqtSignal(str, list)
    group_created_signal = pyqtSignal(dict)
    invite_token_signal = pyqtSignal(str)
    status_signal = pyqtSignal(bool, str)
    peers_signal = pyqtSignal(list)
    route_stats_signal = pyqtSignal(dict)
    key_rotated_signal = pyqtSignal(str)

    active_engine: MeshTunnelEngine | None = None

    def __init__(self, action: str, server_url: str, payload: dict):
        super().__init__()
        self.action = action
        self.raw_server_url = server_url.strip().rstrip("/")
        self.control_url, self.stun_url = build_service_urls(self.raw_server_url)
        self.server_url = self.control_url
        self.payload = payload

    def run(self):
        if self.action == "full_login_fetch_groups":
            try:
                self.log_signal.emit(f"[HTTPS] Вход на Control-сервер {self.control_url}...")
                resp = requests.post(
                    f"{self.control_url}/auth/login",
                    data={
                        "username": self.payload["email"],
                        "password": self.payload["password"],
                    },
                    timeout=5,
                )
                if resp.status_code != 200:
                    try:
                        err_msg = resp.json().get("detail", "Ошибка авторизации")
                    except Exception:
                        err_msg = "Неверный email или пароль"
                    self.auth_result_signal.emit(False, {"error": err_msg})
                    return

                token = resp.json()["access_token"]
                headers = {"Authorization": f"Bearer {token}"}
                self.log_signal.emit("[HTTPS] Авторизация успешна. Получение списка сетей...")

                resp_groups = requests.get(f"{self.control_url}/groups", headers=headers, timeout=5)
                if resp_groups.status_code != 200:
                    raise Exception(f"Не удалось получить список сетей: {resp_groups.text}")

                groups = resp_groups.json()
                self.log_signal.emit(f"[HTTPS] Найдено доступных сетей: {len(groups)}")
                self.groups_ready_signal.emit(token, groups)

            except Exception as e:
                self.log_signal.emit(f"[ERROR] {str(e)}")
                self.auth_result_signal.emit(False, {"error": str(e)})

        elif self.action == "switch_group":
            try:
                token = self.payload["token"]
                headers = {"Authorization": f"Bearer {token}"}
                target_group_id = self.payload.get("group_id")
                new_group_name = self.payload.get("new_group_name")

                if new_group_name or target_group_id is None:
                    group_name_to_create = new_group_name if new_group_name else "My-Mesh-Network"
                    self.log_signal.emit(f"[HTTPS] Создание новой сети '{group_name_to_create}'...")
                    resp_create = requests.post(
                        f"{self.control_url}/groups",
                        json={"name": group_name_to_create},
                        headers=headers,
                        timeout=5,
                    )
                    if resp_create.status_code == 200:
                        group_data = resp_create.json()
                        target_group_id = group_data["id"]
                        self.log_signal.emit(f"[HTTPS] Сеть успешно создана (ID: {target_group_id})")
                        self.group_created_signal.emit(group_data)
                    else:
                        raise Exception(f"Ошибка создания сети (код {resp_create.status_code}): {resp_create.text}")

                self.log_signal.emit(f"[HTTPS] Генерация инвайт-токена для сети (ID: {target_group_id})...")
                resp_token = requests.post(
                    f"{self.control_url}/groups/{target_group_id}/invite-token",
                    headers=headers,
                    timeout=5,
                )
                if resp_token.status_code != 200:
                    raise Exception(f"Ошибка выпуска инвайт-токена: {resp_token.text}")

                invite_token = resp_token.json()["invite_token"]

                self.log_signal.emit(f"[HTTPS] Регистрация устройства '{self.payload['device_name']}' в сети...")
                resp_reg = requests.post(
                    f"{self.control_url}/devices/register",
                    json={
                        "invite_token": invite_token,
                        "device_name": self.payload["device_name"],
                        "public_key": self.payload["public_key"],
                    },
                    timeout=5,
                )

                if resp_reg.status_code == 200:
                    reg_data = resp_reg.json()
                    self.log_signal.emit(f"[SUCCESS] Назначен виртуальный IP: {reg_data['virtual_ip']}")
                    self.auth_result_signal.emit(True, reg_data)
                    self.fetch_peers(self.payload["public_key"])
                else:
                    raise Exception(f"Ошибка регистрации устройства: {resp_reg.text}")

            except Exception as e:
                self.log_signal.emit(f"[ERROR] {str(e)}")
                self.auth_result_signal.emit(False, {"error": str(e)})

        elif self.action == "issue_invite_only":
            try:
                token = self.payload["token"]
                target_group_id = self.payload["group_id"]
                headers = {"Authorization": f"Bearer {token}"}
                resp_token = requests.post(
                    f"{self.control_url}/groups/{target_group_id}/invite-token",
                    headers=headers,
                    timeout=5,
                )
                if resp_token.status_code != 200:
                    raise Exception(f"Ошибка выпуска инвайт-токена: {resp_token.text}")
                fresh_token = resp_token.json()["invite_token"]
                self.invite_token_signal.emit(fresh_token)
                self.log_signal.emit("[HTTPS] Выпущен новый инвайт-токен и скопирован в буфер обмена.")
            except Exception as e:
                self.log_signal.emit(f"[ERROR] {str(e)}")

        elif self.action == "token_login":
            try:
                inv_tok = self.payload["invite_token"]
                self.log_signal.emit("[HTTPS] Регистрация устройства по инвайт-токену...")
                resp_reg = requests.post(
                    f"{self.control_url}/devices/register",
                    json={
                        "invite_token": inv_tok,
                        "device_name": self.payload["device_name"],
                        "public_key": self.payload["public_key"],
                    },
                    timeout=5,
                )

                if resp_reg.status_code == 200:
                    reg_data = resp_reg.json()
                    self.log_signal.emit(f"[SUCCESS] Устройство зарегистрировано! IP: {reg_data['virtual_ip']}")
                    self.auth_result_signal.emit(True, reg_data)
                    self.fetch_peers(self.payload["public_key"])
                else:
                    err_msg = resp_reg.json().get("detail", "Недействительный токен")
                    self.auth_result_signal.emit(False, {"error": err_msg})

            except Exception as e:
                self.log_signal.emit(f"[ERROR] {str(e)}")
                self.auth_result_signal.emit(False, {"error": str(e)})

        elif self.action == "fetch_peers_only":
            self.fetch_peers(self.payload["public_key"])

        elif self.action == "connect":
            try:
                engine = MeshTunnelEngine(
                    server_url=self.control_url,
                    public_key=self.payload.get("public_key", ""),
                    virtual_ip=self.payload.get("virtual_ip", "10.8.x.x"),
                    group_id=self.payload.get("group_id"),
                    group_secret=self.payload.get("group_secret"),
                    relay_ts=self.payload.get("relay_ts"),
                    relay_sig=self.payload.get("relay_sig"),
                    http_client=requests,
                    on_log=self.log_signal.emit,
                    on_route_stats=self.route_stats_signal.emit,
                    stun_url=self.stun_url,
                    stun_host=self.payload.get("stun_host"),
                    stun_port=self.payload.get("stun_port"),
                )
                VPNWorker.active_engine = engine
                engine.start()
                self.status_signal.emit(True, engine.virtual_ip)
                engine.wait()
            except Exception as e:
                self.log_signal.emit(f"[ERROR] Не удалось поднять туннель: {e}")
                self.status_signal.emit(False, "—")

        elif self.action == "disconnect":
            self.log_signal.emit("[TUNNEL] Остановка туннеля...")
            eng = VPNWorker.active_engine
            pub_key = self.payload.get("public_key")
            if eng is not None:
                eng.stop(notify_server=bool(pub_key))
                VPNWorker.active_engine = None
            elif pub_key:
                try:
                    requests.post(
                        f"{self.control_url}/devices/udp-addr",
                        json={"public_key": pub_key, "udp_addr": None, "is_online": False},
                        timeout=3,
                    )
                except Exception:
                    pass

            time.sleep(1.5)
            self.log_signal.emit("[TUNNEL] Туннель отключен.")
            self.status_signal.emit(False, "—")

    def fetch_peers(self, public_key: str):
        try:
            resp = requests.get(
                f"{self.control_url}/devices/peers",
                params={"public_key": public_key},
                timeout=5,
            )
            if resp.status_code == 200:
                peers_data = resp.json()
                formatted_peers = [
                    {
                        "id": p.get("id"),
                        "name": p["name"],
                        "ip": p["virtual_ip"],
                        "is_online": bool(p.get("is_online", False)),
                        "udp_addr": p.get("udp_addr"),
                    }
                    for p in peers_data
                ]
                self.peers_signal.emit(formatted_peers)
            elif resp.status_code == 404:
                self.log_signal.emit("[WARNING] Устройство было удалено из сети. Сгенерирован новый ключ устройства.")
                new_key = f"gost_pub_key_{secrets.token_hex(8)}"
                self.key_rotated_signal.emit(new_key)
                self.auth_result_signal.emit(
                    False, {"error": "Устройство удалено из сети на сервере. Повторите регистрацию."}
                )
            else:
                self.log_signal.emit(f"[WARNING] Не удалось обновить список пиров (HTTPS {resp.status_code}): {resp.text}")
                self.peers_signal.emit([])
        except Exception as e:
            self.log_signal.emit(f"[ERROR] Ошибка получения пиров: {str(e)}")


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Mesh VPN")
        self.resize(640, 580)

        self.config_file = str(get_config_path())
        config = self.load_config()

        self.device_public_key = config.get("public_key") or f"gost_pub_key_{secrets.token_hex(8)}"
        self.saved_device_name = config.get("device_name", "My-Workstation")
        self.group_id = config.get("group_id")
        self.group_secret = config.get("group_secret")
        self.relay_ts = config.get("relay_ts")
        self.relay_sig = config.get("relay_sig")
        self.stun_host = config.get("stun_host")
        self.stun_port = config.get("stun_port")
        self.save_config(
            self.saved_device_name,
            self.device_public_key,
            group_id=self.group_id,
            group_secret=self.group_secret,
            relay_ts=self.relay_ts,
            relay_sig=self.relay_sig,
            stun_host=self.stun_host,
            stun_port=self.stun_port,
        )

        self.user_jwt_token = None
        self.last_invite_token = None
        self.peer_route_stats = {}
        self._last_peers = []
        self.is_vpn_connected = False
        self.assigned_ip = config.get("virtual_ip") or "—"
        self.auth_mode = config.get("auth_mode") or ("account" if config.get("group_id") is not None else "token")
        self._is_switching_group = False
        self._active_workers = []

        self.stacked_widget = QStackedWidget()
        self.setCentralWidget(self.stacked_widget)

        self.init_login_screen()
        self.init_dashboard_screen()

        self.stacked_widget.setCurrentIndex(0)
        self._check_and_log_privileges(show_dialog=False)

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.auto_refresh_peers)

    def _check_and_log_privileges(self, show_dialog: bool = False) -> bool:
        try:
            ok, msg = vpn_core.check_tun_privileges()
        except Exception as e:
            ok, msg = False, f"Ошибка проверки прав TUN: {e}"

        if ok:
            self.log_box.append(f"[PERM] {msg}")
            self.perm_banner.setText(f"Права TUN: ✅ {msg}")
            self.perm_banner.setStyleSheet("color: #1e7e34; font-size: 12px;")
        else:
            self.log_box.append(f"[PERM-WARN] {msg}")
            self.perm_banner.setText(f"Права TUN: ⚠️ {msg}")
            self.perm_banner.setStyleSheet("color: #b02a37; font-size: 12px; font-weight: bold;")
            if show_dialog:
                QMessageBox.warning(self, "Недостаточно прав для TUN", msg)
        return ok

    def _start_worker(self, worker: VPNWorker):
        self._active_workers.append(worker)
        worker.finished.connect(lambda w=worker: self._cleanup_worker(w))
        worker.start()

    def _cleanup_worker(self, worker: VPNWorker):
        if worker in self._active_workers:
            self._active_workers.remove(worker)
        worker.deleteLater()

    def load_config(self) -> dict:
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def save_config(
        self,
        device_name: str,
        public_key: str,
        auth_mode: str | None = None,
        virtual_ip: str | None = None,
        group_id: int | None = None,
        group_secret: str | None = None,
        relay_ts: int | None = None,
        relay_sig: str | None = None,
        stun_host: str | None = None,
        stun_port: int | None = None,
    ):
        existing = self.load_config()
        data = {
            "device_name": device_name,
            "public_key": public_key,
            "auth_mode": auth_mode if auth_mode is not None else existing.get("auth_mode", "account"),
            "virtual_ip": virtual_ip if virtual_ip is not None else existing.get("virtual_ip"),
            "group_id": group_id if group_id is not None else existing.get("group_id"),
            "group_secret": group_secret if group_secret is not None else existing.get("group_secret"),
            "relay_ts": relay_ts if relay_ts is not None else existing.get("relay_ts"),
            "relay_sig": relay_sig if relay_sig is not None else existing.get("relay_sig"),
            "stun_host": stun_host if stun_host is not None else existing.get("stun_host"),
            "stun_port": stun_port if stun_port is not None else existing.get("stun_port"),
        }
        try:
            Path(self.config_file).resolve().parent.mkdir(parents=True, exist_ok=True)
            with open(self.config_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=4)
        except Exception as e:
            print(f"[WARNING] Не удалось сохранить конфиг устройства: {e}")

    def on_key_rotated(self, new_key: str):
        self.device_public_key = new_key
        self.group_id = None
        self.group_secret = None
        self.relay_ts = None
        self.relay_sig = None
        self.stun_host = None
        self.stun_port = None
        self.assigned_ip = "—"
        self.save_config(
            self.saved_device_name,
            self.device_public_key,
            virtual_ip=None,
            group_id=None,
            group_secret=None,
            relay_ts=None,
            relay_sig=None,
            stun_host=None,
            stun_port=None,
        )

    def apply_dashboard_mode(self):
        is_token_mode = self.auth_mode == "token"
        self.group_panel_widget.setVisible(not is_token_mode)
        self.token_btn.setVisible(not is_token_mode)

    def init_login_screen(self):
        widget = QWidget()
        layout = QVBoxLayout()

        title = QLabel("<h2>Авторизация в Mesh VPN</h2>")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.server_url_input = QLineEdit(DEFAULT_SERVER_URL)
        self.server_url_input.setPlaceholderText(DEFAULT_SERVER_URL)
        self.device_name_input = QLineEdit(self.saved_device_name)
        self.device_name_input.setPlaceholderText("Имя этого устройства")

        mode_layout = QHBoxLayout()
        self.user_pass_radio = QRadioButton("Войти по аккаунту")
        self.token_radio = QRadioButton("По инвайт-токену")
        self.user_pass_radio.setChecked(True)
        mode_layout.addWidget(self.user_pass_radio)
        mode_layout.addWidget(self.token_radio)

        self.email_input = QLineEdit()
        self.email_input.setPlaceholderText("Email пользователя")
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Пароль")
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)

        self.token_input = QLineEdit()
        self.token_input.setPlaceholderText("Вставьте инвайт-токен")
        self.token_input.setVisible(False)

        self.user_pass_radio.toggled.connect(self.toggle_login_mode)

        submit_btn = QPushButton("Войти в аккаунт")
        submit_btn.setStyleSheet("background-color: #007bff; color: white; font-weight: bold; padding: 10px;")
        submit_btn.clicked.connect(self.handle_auth)

        layout.addStretch()
        layout.addWidget(title)
        layout.addWidget(QLabel("Адрес Control-сервера:"))
        layout.addWidget(self.server_url_input)
        layout.addWidget(QLabel("Имя этого устройства:"))
        layout.addWidget(self.device_name_input)
        layout.addWidget(QLabel("Режим подключения:"))
        layout.addLayout(mode_layout)
        layout.addWidget(self.email_input)
        layout.addWidget(self.password_input)
        layout.addWidget(self.token_input)
        layout.addWidget(submit_btn)
        layout.addStretch()

        widget.setLayout(layout)
        self.stacked_widget.addWidget(widget)

    def toggle_login_mode(self):
        is_user_mode = self.user_pass_radio.isChecked()
        self.email_input.setVisible(is_user_mode)
        self.password_input.setVisible(is_user_mode)
        self.token_input.setVisible(not is_user_mode)

    def init_dashboard_screen(self):
        widget = QWidget()
        main_layout = QVBoxLayout()

        self.group_panel_widget = QWidget()
        group_panel = QHBoxLayout(self.group_panel_widget)
        group_panel.setContentsMargins(0, 0, 0, 0)
        group_panel.addWidget(QLabel("<b>Активная Mesh-сеть:</b>"))

        self.networks_combo = QComboBox()
        self.networks_combo.setMinimumWidth(220)
        self.networks_combo.currentIndexChanged.connect(self.on_group_changed)
        group_panel.addWidget(self.networks_combo)

        create_group_btn = QPushButton("+ Создать сеть")
        create_group_btn.setStyleSheet("background-color: #6c757d; color: white; padding: 4px 8px;")
        create_group_btn.clicked.connect(self.prompt_create_new_group)
        group_panel.addWidget(create_group_btn)

        group_panel.addStretch()
        main_layout.addWidget(self.group_panel_widget)

        self.perm_banner = QLabel("Права TUN: проверка...")
        main_layout.addWidget(self.perm_banner)

        self.tabs = QTabWidget()

        tunnel_tab = QWidget()
        tunnel_layout = QVBoxLayout()

        self.status_label = QLabel("Статус: 🔴 Отключено")
        self.status_label.setStyleSheet("font-size: 14px; font-weight: bold; color: red;")
        self.ip_label = QLabel("Виртуальный IP: —")

        copy_ip_btn = QPushButton("Копировать IP")
        copy_ip_btn.clicked.connect(self.copy_virtual_ip)

        self.token_btn = QPushButton("Новый токен")
        self.token_btn.clicked.connect(self.request_new_invite_token)

        ip_row = QHBoxLayout()
        ip_row.addWidget(self.ip_label)
        ip_row.addWidget(copy_ip_btn)
        ip_row.addWidget(self.token_btn)
        ip_row.addStretch()

        self.connect_btn = QPushButton("Подключиться к VPN")
        self.connect_btn.setStyleSheet("background-color: #28a745; color: white; font-size: 14px; padding: 8px;")
        self.connect_btn.clicked.connect(self.toggle_vpn)

        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)

        tunnel_layout.addWidget(self.status_label)
        tunnel_layout.addLayout(ip_row)
        tunnel_layout.addWidget(self.connect_btn)
        tunnel_layout.addWidget(QLabel("Логи событий:"))
        tunnel_layout.addWidget(self.log_box)
        tunnel_tab.setLayout(tunnel_layout)

        peers_tab = QWidget()
        peers_layout = QVBoxLayout()

        self.peers_table = QTableWidget()
        self.peers_table.setColumnCount(4)
        self.peers_table.setHorizontalHeaderLabels(["Имя устройства", "VPN IP", "Статус", "Канал / Задержка"])
        self.peers_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.peers_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.peers_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

        buttons_layout = QHBoxLayout()

        refresh_peers_btn = QPushButton("Обновить список")
        refresh_peers_btn.setStyleSheet("background-color: #17a2b8; color: white; font-weight: bold; padding: 6px;")
        refresh_peers_btn.clicked.connect(self.manual_refresh_peers)

        delete_peer_btn = QPushButton("Удалить выбранное устройство")
        delete_peer_btn.setStyleSheet("background-color: #dc3545; color: white; font-weight: bold; padding: 6px;")
        delete_peer_btn.clicked.connect(self.delete_selected_peer)

        buttons_layout.addWidget(refresh_peers_btn)
        buttons_layout.addWidget(delete_peer_btn)

        peers_layout.addWidget(QLabel("Доступные узлы вашей сети:"))
        peers_layout.addWidget(self.peers_table)
        peers_layout.addLayout(buttons_layout)
        peers_tab.setLayout(peers_layout)

        self.tabs.addTab(tunnel_tab, "Соединение")
        self.tabs.addTab(peers_tab, "Устройства (Peers)")

        main_layout.addWidget(self.tabs)
        widget.setLayout(main_layout)
        self.stacked_widget.addWidget(widget)

    def copy_virtual_ip(self):
        if not self.assigned_ip or self.assigned_ip == "—":
            QMessageBox.information(self, "Инфо", "Виртуальный IP ещё не назначен.")
            return
        QApplication.clipboard().setText(self.assigned_ip)
        self.log_box.append(f"[UI] Виртуальный IP {self.assigned_ip} скопирован в буфер обмена.")

    def request_new_invite_token(self):
        if not self.user_jwt_token or self.group_id is None:
            QMessageBox.information(
                self,
                "Инфо",
                "Выпуск нового токена доступен после входа по аккаунту и выбора сети.",
            )
            return
        worker = VPNWorker(
            "issue_invite_only",
            self.current_server,
            {"token": self.user_jwt_token, "group_id": self.group_id},
        )
        self._connect_worker_signals(worker)
        self._start_worker(worker)

    def on_invite_token_received(self, token: str):
        self.last_invite_token = token
        if token:
            QApplication.clipboard().setText(token)

    def on_route_stats_updated(self, stats: dict):
        self.peer_route_stats = stats or {}
        if self._last_peers:
            self.update_peers_table(self._last_peers)

    def _connect_worker_signals(self, worker: VPNWorker):
        worker.log_signal.connect(self.log_box.append)
        worker.peers_signal.connect(self.update_peers_table)
        worker.invite_token_signal.connect(self.on_invite_token_received)
        worker.route_stats_signal.connect(self.on_route_stats_updated)
        worker.key_rotated_signal.connect(self.on_key_rotated)

    def handle_auth(self):
        server_url = self.server_url_input.text().strip()
        device_name = self.device_name_input.text().strip()

        if not server_url or not device_name:
            QMessageBox.warning(self, "Ошибка", "Укажите адрес сервера и имя устройства!")
            return

        try:
            build_service_urls(server_url)
        except ValueError as e:
            QMessageBox.warning(self, "Ошибка", str(e))
            return

        self.saved_device_name = device_name
        self.save_config(self.saved_device_name, self.device_public_key)

        self.current_server = server_url
        self.current_device_name = device_name

        self.btn_ref = self.sender()
        self.btn_ref.setEnabled(False)
        self.btn_ref.setText("Авторизация...")

        if self.user_pass_radio.isChecked():
            email = self.email_input.text().strip()
            password = self.password_input.text().strip()
            if not email or not password:
                QMessageBox.warning(self, "Ошибка", "Заполните Email и пароль!")
                self.btn_ref.setEnabled(True)
                self.btn_ref.setText("Войти в аккаунт")
                return

            payload = {"email": email, "password": password}
            self.auth_mode = "account" if self.user_pass_radio.isChecked() else "token"
            self.worker = VPNWorker("full_login_fetch_groups", self.current_server, payload)
            self.worker.groups_ready_signal.connect(self.on_groups_loaded)
            self.worker.auth_result_signal.connect(self.on_auth_completed)
        else:
            token = self.token_input.text().strip()
            if not token:
                QMessageBox.warning(self, "Ошибка", "Введите инвайт-токен!")
                self.btn_ref.setEnabled(True)
                self.btn_ref.setText("Войти в аккаунт")
                return

            payload = {
                "invite_token": token,
                "device_name": device_name,
                "public_key": self.device_public_key,
            }
            self.worker = VPNWorker("token_login", self.current_server, payload)
            self.worker.auth_result_signal.connect(self.on_auth_completed)

        self._connect_worker_signals(self.worker)
        self._start_worker(self.worker)

    def on_groups_loaded(self, token: str, groups: list):
        self.user_jwt_token = token

        self.networks_combo.blockSignals(True)
        self.networks_combo.clear()

        if not groups:
            target_group_id = None
            new_name = "My-Mesh-Network"
        else:
            for g in groups:
                self.networks_combo.addItem(g["name"], g["id"])
            target_group_id = groups[0]["id"]
            new_name = None

        self.networks_combo.blockSignals(False)
        self.switch_to_group(group_id=target_group_id, new_group_name=new_name)

    def on_group_changed(self, index: int):
        if index < 0 or not self.user_jwt_token or self._is_switching_group:
            return

        group_id = self.networks_combo.currentData()
        if group_id is None:
            return

        group_name = self.networks_combo.currentText()
        self.log_box.append(f"[INFO] Переключение на сеть '{group_name}' (ID: {group_id})...")

        if self.is_vpn_connected:
            self._disconnect_and_switch(group_id=group_id)
        else:
            self.switch_to_group(group_id=group_id)

    def prompt_create_new_group(self):
        if not self.user_jwt_token:
            QMessageBox.information(self, "Информация", "Создание сетей доступно только при входе по аккаунту.")
            return

        new_name, ok = QInputDialog.getText(self, "Новая сеть", "Введите название новой Mesh-сети:")
        if ok and new_name.strip():
            clean_name = new_name.strip()
            if self.is_vpn_connected:
                self._disconnect_and_switch(new_group_name=clean_name)
            else:
                self.switch_to_group(new_group_name=clean_name)

    def _disconnect_and_switch(self, group_id=None, new_group_name=None):
        self.connect_btn.setEnabled(False)
        disc_worker = VPNWorker("disconnect", self.current_server, {"public_key": self.device_public_key})
        self._connect_worker_signals(disc_worker)
        disc_worker.status_signal.connect(self.on_connection_changed)

        def _after_disconnect():
            self.switch_to_group(group_id=group_id, new_group_name=new_group_name)

        disc_worker.finished.connect(_after_disconnect)
        self.worker = disc_worker
        self._start_worker(disc_worker)

    def switch_to_group(self, group_id=None, new_group_name=None):
        payload = {
            "token": self.user_jwt_token,
            "group_id": group_id,
            "new_group_name": new_group_name,
            "device_name": self.current_device_name,
            "public_key": self.device_public_key,
        }
        self.worker = VPNWorker("switch_group", self.current_server, payload)
        self._connect_worker_signals(self.worker)
        self.worker.auth_result_signal.connect(self.on_auth_completed)
        self.worker.group_created_signal.connect(self.on_new_group_created)
        self._start_worker(self.worker)

    def on_new_group_created(self, group_data: dict):
        self._is_switching_group = True
        self.networks_combo.blockSignals(True)

        self.networks_combo.addItem(group_data["name"], group_data["id"])
        index = self.networks_combo.findData(group_data["id"])
        if index != -1:
            self.networks_combo.setCurrentIndex(index)

        self.networks_combo.blockSignals(False)
        self._is_switching_group = False

    def on_auth_completed(self, success: bool, data: dict):
        if hasattr(self, "btn_ref") and self.btn_ref:
            self.btn_ref.setEnabled(True)
            self.btn_ref.setText("Войти в аккаунт")

        if success:
            self.assigned_ip = data.get("virtual_ip", "10.8.x.x")
            if data.get("group_id") is not None:
                self.group_id = data.get("group_id")
            if data.get("group_secret"):
                self.group_secret = data.get("group_secret")
            if data.get("relay_ts") is not None:
                self.relay_ts = data.get("relay_ts")
            if data.get("relay_sig"):
                self.relay_sig = data.get("relay_sig")
            if data.get("stun_host"):
                self.stun_host = data.get("stun_host")
            if data.get("stun_port") is not None:
                self.stun_port = data.get("stun_port")

            self.save_config(
                self.saved_device_name,
                self.device_public_key,
                virtual_ip=self.assigned_ip,
                group_id=self.group_id,
                group_secret=self.group_secret,
                relay_ts=self.relay_ts,
                relay_sig=self.relay_sig,
                stun_host=self.stun_host,
                stun_port=self.stun_port,
                auth_mode=self.auth_mode,
            )
            self.apply_dashboard_mode()

            self.stacked_widget.setCurrentIndex(1)
            self.log_box.append(f"[SUCCESS] Готово! Назначен виртуальный IP: {self.assigned_ip}")

            self.ip_label.setText(f"Виртуальный IP: {self.assigned_ip}")
            self.on_connection_changed(False, self.assigned_ip)

            self.refresh_timer.start(10000)
        else:
            err_msg = data.get("error", "Неизвестная ошибка")
            QMessageBox.critical(self, "Ошибка сети", f"Не удалось подключиться к сети:\n{err_msg}")

    def toggle_vpn(self):
        self.connect_btn.setEnabled(False)

        if not self.is_vpn_connected:
            if not self._check_and_log_privileges(show_dialog=True):
                self.connect_btn.setEnabled(True)
                return

            self.worker = VPNWorker(
                "connect",
                self.current_server,
                {
                    "public_key": self.device_public_key,
                    "virtual_ip": self.assigned_ip,
                    "group_id": self.group_id,
                    "group_secret": self.group_secret,
                    "relay_ts": self.relay_ts,
                    "relay_sig": self.relay_sig,
                    "stun_host": self.stun_host,
                    "stun_port": self.stun_port,
                },
            )
        else:
            self.worker = VPNWorker(
                "disconnect",
                self.current_server,
                {
                    "public_key": self.device_public_key,
                },
            )

        self._connect_worker_signals(self.worker)
        self.worker.status_signal.connect(self.on_connection_changed)
        self._start_worker(self.worker)

    def on_connection_changed(self, is_connected: bool, virtual_ip: str):
        self.is_vpn_connected = is_connected
        self.connect_btn.setEnabled(True)

        if is_connected:
            self.status_label.setText("Статус: 🟢 Подключено (P2P Mesh)")
            self.status_label.setStyleSheet("font-size: 14px; font-weight: bold; color: green;")
            self.ip_label.setText(f"Виртуальный IP: {virtual_ip}")
            self.connect_btn.setText("Отключиться от VPN")
            self.connect_btn.setStyleSheet("background-color: #dc3545; color: white; font-size: 14px; padding: 8px;")
        else:
            self.status_label.setText("Статус: 🔴 Отключено")
            self.status_label.setStyleSheet("font-size: 14px; font-weight: bold; color: red;")
            self.ip_label.setText(f"Виртуальный IP: {self.assigned_ip if self.assigned_ip != '—' else '—'}")
            self.connect_btn.setText("Подключиться к VPN")
            self.connect_btn.setStyleSheet("background-color: #28a745; color: white; font-size: 14px; padding: 8px;")

    def manual_refresh_peers(self):
        if not hasattr(self, "current_server") or not self.current_server:
            self.current_server = self.server_url_input.text().strip()

        # self.log_box.append("[INFO] Обновление списка пиров...")
        self.worker = VPNWorker("fetch_peers_only", self.current_server, {"public_key": self.device_public_key})
        self._connect_worker_signals(self.worker)
        self._start_worker(self.worker)

    def auto_refresh_peers(self):
        if hasattr(self, "current_server") and self.current_server and self.stacked_widget.currentIndex() == 1:
            self.worker = VPNWorker("fetch_peers_only", self.current_server, {"public_key": self.device_public_key})
            self.worker.log_signal.connect(lambda msg: None)
            self.worker.peers_signal.connect(self.update_peers_table)
            self.worker.route_stats_signal.connect(self.on_route_stats_updated)
            self._start_worker(self.worker)

    def delete_selected_peer(self):
        selected_rows = self.peers_table.selectionModel().selectedRows()
        if not selected_rows:
            QMessageBox.warning(self, "Внимание", "Выберите устройство в таблице для удаления!")
            return

        row = selected_rows[0].row()
        peer_name = self.peers_table.item(row, 0).text()
        peer_id = self.peers_table.item(row, 0).data(Qt.ItemDataRole.UserRole)

        if not peer_id:
            QMessageBox.critical(self, "Ошибка", "Не удалось определить ID выбранного устройства.")
            return

        confirm = QMessageBox.question(
            self,
            "Подтверждение",
            f"Вы уверены, что хотите удалить устройство '{peer_name}'?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )

        if confirm == QMessageBox.StandardButton.Yes:
            headers = {}
            if self.user_jwt_token:
                headers["Authorization"] = f"Bearer {self.user_jwt_token}"
            try:
                control_url, _ = build_service_urls(self.current_server)
                resp = requests.delete(f"{control_url}/devices/{peer_id}", headers=headers, timeout=5)
                if resp.status_code == 200:
                    self.log_box.append(f"[HTTPS] Устройство '{peer_name}' удалено.")
                    self.peers_table.removeRow(row)
                else:
                    QMessageBox.critical(self, "Ошибка", f"Сервер вернул ошибку: {resp.text}")
            except Exception as e:
                QMessageBox.critical(self, "Ошибка сети", f"Не удалось связаться с сервером: {str(e)}")

    def update_peers_table(self, peers: list):
        self._last_peers = list(peers)
        self.peers_table.setRowCount(len(peers))
        for row, peer in enumerate(peers):
            peer_ip = peer["ip"]
            name_item = QTableWidgetItem(peer["name"])
            name_item.setData(Qt.ItemDataRole.UserRole, peer.get("id"))

            is_online = bool(peer.get("is_online", False))
            has_udp = bool(peer.get("udp_addr"))
            route_info = self.peer_route_stats.get(peer_ip, {})
            has_local_session = bool(route_info.get("has_session"))

            if has_local_session:
                status_text = "🟢 Сессия активна"
            elif is_online or has_udp:
                status_text = "🟢 Online"
            else:
                status_text = "🔴 Offline"

            mode = route_info.get("mode") or ("P2P" if has_udp else "RELAY")
            rtt = route_info.get("rtt_ms")
            channel_text = f"{mode} · {rtt:.0f} мс" if isinstance(rtt, (int, float)) else mode

            self.peers_table.setItem(row, 0, name_item)
            self.peers_table.setItem(row, 1, QTableWidgetItem(peer_ip))

            status_text_item = QTableWidgetItem(status_text)
            if status_text.startswith("🔴"):
                status_text_item.setForeground(Qt.GlobalColor.darkGray)
            self.peers_table.setItem(row, 2, status_text_item)

            self.peers_table.setItem(row, 3, QTableWidgetItem(channel_text))


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())