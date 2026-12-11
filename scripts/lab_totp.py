#!/usr/bin/env python3
"""教材用：管理画面の利用者の現在のワンタイムコード（TOTP, RFC 6238, SHA-1, 30秒, 6桁）を出す。

鍵は db/init.sql と同じく sha1('lab-totp-seed:<username>')。架空アカウント専用。
使い方: python3 scripts/lab_totp.py <username> [--wrong]
  --wrong を付けると、前後1区間のどれとも一致しない6桁を出す（誤りのコードの検査用）。
"""
import hashlib
import hmac
import struct
import sys
import time


def code(seed: bytes, at: float) -> str:
    mac = hmac.new(seed, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: lab_totp.py <username> [--wrong]", file=sys.stderr)
        return 2
    seed = hashlib.sha1(f"lab-totp-seed:{sys.argv[1]}".encode()).digest()
    now = time.time()
    if "--wrong" in sys.argv[2:]:
        valid = {code(seed, now + d * 30) for d in range(-2, 3)}
        for cand in ("000000", "111111", "222222", "333333"):
            if cand not in valid:
                print(cand)
                return 0
        return 1
    print(code(seed, now))
    return 0


if __name__ == "__main__":
    sys.exit(main())
