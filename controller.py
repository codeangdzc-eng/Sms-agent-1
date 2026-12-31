#!/usr/bin/env python3
"""Creates one signed command to send by SMS from the paired controller number.

Usage: python3 controller.py FLASHLIGHT ON
The pairing secret is prompted for and never stored.
"""
import base64
import getpass
import hashlib
import hmac
import secrets
import sys
import time


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def sign(secret: str, command: str, issued_at: int, nonce: str) -> str:
    key = base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))
    signed = f"RA1|{issued_at}|{nonce}|{command}"
    mac = hmac.new(key, signed.encode("utf-8"), hashlib.sha256).digest()[:16]
    return f"{signed}|{b64(mac)}"


if __name__ == "__main__":
    command = " ".join(sys.argv[1:]).strip()
    if not command:
        sys.exit(__doc__)
    secret = getpass.getpass("Pairing secret: ").strip()
    print(sign(secret, command, int(time.time()), b64(secrets.token_bytes(12))))
