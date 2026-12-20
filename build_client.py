import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
CLIENT_DIR = ROOT_DIR / "client"
CORE_DIR = CLIENT_DIR / "core"


def _resolve_entry(filename: str) -> Path:
    candidates = [
        CLIENT_DIR / filename,
        ROOT_DIR / filename,
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


GUI_ENTRY = _resolve_entry("client_gui.py")
CLI_ENTRY = _resolve_entry("client.py")
KUZ_SRC = CORE_DIR / "kuz_ctr.c"
WINTUN_DLL = CORE_DIR / "wintun.dll"

DIST_ROOT = ROOT_DIR / "dist"
BUILD_ROOT = ROOT_DIR / "build"
GUI_APP_NAME = "MeshVPNClient"
CLI_APP_NAME = "MeshVPNClientCLI"


def get_native_lib_path() -> Path:
    if platform.system() == "Windows":
        return CORE_DIR / "kuz_ctr.dll"
    return CORE_DIR / "kuz_ctr.so"


def build_native_kuz(skip_compile: bool = False) -> Path:
    out_lib = get_native_lib_path()
    if skip_compile:
        if not out_lib.exists():
            raise FileNotFoundError(f"Флаг --skip-native задан, но библиотека не найдена: {out_lib}")
        print(f"[1/3] Используется готовая нативная библиотека: {out_lib}")
        return out_lib

    if not KUZ_SRC.exists():
        raise FileNotFoundError(f"Не найден исходник {KUZ_SRC}")

    system = platform.system()
    if system == "Windows":
        gcc = shutil.which("gcc") or shutil.which("x86_64-w64-mingw32-gcc")
        if gcc:
            cmd = [gcc, "-O3", "-shared", "-Wall", "-Wextra", str(KUZ_SRC), "-o", str(out_lib)]
        elif shutil.which("cl"):
            cmd = ["cl", "/O2", "/LD", str(KUZ_SRC), f"/Fe:{out_lib}"]
        else:
            if out_lib.exists():
                print(f"[WARN] Компилятор C не найден, используем существующую {out_lib}")
                return out_lib
            raise RuntimeError("Не найден компилятор gcc (MinGW) или cl (MSVC) для сборки kuz_ctr.dll")
    else:
        cc = shutil.which("gcc") or shutil.which("clang")
        if not cc:
            if out_lib.exists():
                print(f"[WARN] Компилятор C не найден, используем существующую {out_lib}")
                return out_lib
            raise RuntimeError("Не найден gcc или clang для сборки kuz_ctr.so")
        cmd = [cc, "-O3", "-shared", "-fPIC", "-Wall", "-Wextra", str(KUZ_SRC), "-o", str(out_lib)]

    print("[1/3] Сборка нативного модуля Кузнечик-CTR:", " ".join(cmd))
    subprocess.run(cmd, check=True)
    if not out_lib.exists():
        raise RuntimeError(f"Библиотека не собралась: {out_lib}")
    print(f"[OK] Нативная библиотека готова: {out_lib}")
    return out_lib


def build_pyinstaller_target(
    entry_script: Path,
    app_name: str,
    native_lib: Path,
    windowed: bool,
) -> Path:
    if not entry_script.exists():
        raise FileNotFoundError(f"Не найден входной файл: {entry_script}")

    out_app_dir = DIST_ROOT / app_name
    if out_app_dir.exists():
        shutil.rmtree(out_app_dir)

    sep = ";" if platform.system() == "Windows" else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed" if windowed else "--console",
        "--name",
        app_name,
        "--distpath",
        str(DIST_ROOT),
        "--workpath",
        str(BUILD_ROOT / f"pyinstaller_{app_name.lower()}"),
        "--specpath",
        str(BUILD_ROOT),
        "--paths",
        str(ROOT_DIR),
        "--paths",
        str(CLIENT_DIR),
        "--paths",
        str(CORE_DIR),
        "--collect-submodules",
        "client",
        "--collect-submodules",
        "cryptography",
        "--hidden-import",
        "client.core.mesh_engine",
        "--hidden-import",
        "client.core.p2p_security",
        "--hidden-import",
        "client.core.vpn_core",
        "--add-binary",
        f"{native_lib}{sep}.",
        "--add-binary",
        f"{native_lib}{sep}client/core",
    ]

    if platform.system() == "Windows":
        if WINTUN_DLL.exists():
            cmd.extend([
                "--add-binary",
                f"{WINTUN_DLL}{sep}.",
                "--add-binary",
                f"{WINTUN_DLL}{sep}client/core",
            ])
        else:
            print(f"[WARN] Не найден {WINTUN_DLL} — в Windows для работы TUN он понадобится.")

    cmd.append(str(entry_script))

    print(f"[2/3] Сборка {app_name} через PyInstaller...")
    subprocess.run(cmd, check=True)
    print(f"[OK] Сборка завершена: {out_app_dir}")
    return out_app_dir


def prepare_release_folder(out_app_dir: Path, app_name: str, is_cli: bool = False) -> None:
    print(f"[3/3] Оформление папки релиза {app_name}...")
    if platform.system() != "Windows":
        launcher = out_app_dir / "run_client.sh"
        launcher.write_text(
            "#!/usr/bin/env bash\n"
            "set -e\n"
            "SCRIPT_DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n"
            "cd \"$SCRIPT_DIR\"\n"
            f"exec sudo \"$SCRIPT_DIR/{app_name}\" \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(launcher, 0o755)
    print(f"[OK] Готовая папка клиента: {out_app_dir}")


def parse_args():
    parser = argparse.ArgumentParser(description="Сборка Mesh VPN клиента")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--with-cli",
        action="store_true",
        help="Собрать и GUI, и консольный клиент",
    )
    group.add_argument(
        "--only-cli",
        action="store_true",
        help="Собрать только консольный клиент",
    )
    parser.add_argument(
        "--skip-native",
        action="store_true",
        help="Не компилировать kuz_ctr",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        native_lib = build_native_kuz(skip_compile=args.skip_native)

        if not args.only_cli:
            gui_dir = build_pyinstaller_target(GUI_ENTRY, GUI_APP_NAME, native_lib, windowed=True)
            prepare_release_folder(gui_dir, GUI_APP_NAME, is_cli=False)

        if args.with_cli or args.only_cli:
            cli_dir = build_pyinstaller_target(CLI_ENTRY, CLI_APP_NAME, native_lib, windowed=False)
            prepare_release_folder(cli_dir, CLI_APP_NAME, is_cli=True)
    except Exception as exc:
        print(f"[ERROR] Автосборка прервана: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
