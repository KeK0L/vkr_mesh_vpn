import secrets
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
CORE_DIR = ROOT_DIR / "client" / "core"
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

import vpn_core

# Эталонные значения из ГОСТ 34.12-2018, Приложение А.2.4 и А.2.5
GOST_KEY = bytes.fromhex(
    "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"
)
GOST_PT_BLOCK = bytes.fromhex("1122334455667700ffeeddccbbaa9988")
GOST_CT_BLOCK = bytes.fromhex("7f679d90bebc24305a468d42b9d4edcd")


def run_gost_checks():
    crypto_probe = vpn_core.GostCrypto(GOST_KEY, b"\x00" * 8)

    # 1. Эталонный блок ГОСТ 34.12-2018 (А.2.5)
    if hasattr(crypto_probe, "encrypt_block"):
        enc = crypto_probe.encrypt_block(GOST_PT_BLOCK)
        assert enc == GOST_CT_BLOCK, (
            f"Несовпадение с эталоном ГОСТ А.2.5: {enc.hex()} != {GOST_CT_BLOCK.hex()}"
        )
        print("[OK] Эталонный блок ГОСТ 34.12-2018 (А.2.5) совпал.")
    else:
        print("[WARN] encrypt_block не экспортирован — прямой тест блока А.2.5 пропущен.")

    # 2. Обратимость и длины шифротекста CTR на граничных длинах (0..1500 Б)
    test_lengths = [
        0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 47, 48, 49,
        63, 64, 65, 128, 576, 1320, 1380, 1450, 1500,
    ]
    iv = bytes.fromhex("0123456789abcdef")

    for length in test_lengths:
        plain = secrets.token_bytes(length)
        enc_ctx = vpn_core.GostCrypto(GOST_KEY, iv)
        dec_ctx = vpn_core.GostCrypto(GOST_KEY, iv)

        ct = enc_ctx.transform(plain)
        assert len(ct) == length, f"Длина шифротекста {len(ct)} != {length}"
        if length > 0:
            assert ct != plain, f"Открытый текст не изменился при длине {length}"

        rec = dec_ctx.transform(ct)
        assert rec == plain, f"Ошибка восстановления на длине {length}"

    print("[OK] Обратимость и длины шифротекста проверены на всех граничных размерах (0..1500 Б).")

    # 3. Проверка transform_batch на пакетах кратных и некратных 16 байтам
    sample_pkts = [secrets.token_bytes(n) for n in (1, 15, 16, 17, 20, 64, 128, 500, 1320, 1380, 1450)]
    c1 = vpn_core.GostCrypto(GOST_KEY, iv)
    c2 = vpn_core.GostCrypto(GOST_KEY, iv)
    if hasattr(c1, "transform_batch"):
        batch_ct = c1.transform_batch(sample_pkts)
        single_ct = [c2.transform(p) for p in sample_pkts]
        assert batch_ct == single_ct, "transform_batch отличается от поштучного transform!"
        print("[OK] transform_batch полностью идентичен поштучному transform.")


if __name__ == "__main__":
    run_gost_checks()