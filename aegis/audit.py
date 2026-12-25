"""Append-only event log: each entry carries the hash of the one before it and an Ed25519 signature."""
import hashlib
import json
import os
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _digest(e):
    body = {k: e[k] for k in ("seq", "ts", "type", "data", "prev")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Audit:
    def __init__(self, home: Path):
        self.path, keyfile = home / "audit.jsonl", home / "audit.key"
        self.lock = threading.Lock()
        if not keyfile.exists():
            raw = Ed25519PrivateKey.generate().private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
            fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, raw)
            os.close(fd)
        self.key = Ed25519PrivateKey.from_private_bytes(keyfile.read_bytes())
        self.seq, self.prev = 0, "0" * 64
        if self.path.exists():
            for line in self.path.read_text().splitlines()[-1:]:
                try:
                    e = json.loads(line)
                    self.seq, self.prev = e["seq"], e["hash"]
                except (ValueError, KeyError):
                    pass  # verify() reports the damage

    def add(self, type_: str, **data) -> dict:
        with self.lock:
            e = {"seq": self.seq + 1, "ts": round(time.time(), 3), "type": type_, "data": data, "prev": self.prev}
            e["hash"] = _digest(e)
            e["sig"] = self.key.sign(bytes.fromhex(e["hash"])).hex()
            with open(self.path, "a") as f:
                f.write(json.dumps(e) + "\n")
            self.seq, self.prev = e["seq"], e["hash"]
            return e

    def tail(self, n=200):
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(errors="replace").splitlines()[-n:]:
            try:
                out.append(json.loads(line))
            except ValueError:
                out.append({"seq": "?", "type": "UNREADABLE", "data": {}})
        return out

    def verify(self) -> dict:
        prev, n, pub = "0" * 64, 0, self.key.public_key()
        lines = self.path.read_text(errors="replace").splitlines() if self.path.exists() else []
        for n, line in enumerate(lines, 1):
            try:
                e = json.loads(line)
                why = ("sequence gap" if e["seq"] != n else "chain broken" if e["prev"] != prev
                       else "content changed" if e["hash"] != _digest(e) else "")
                if not why:
                    pub.verify(bytes.fromhex(e["sig"]), bytes.fromhex(e["hash"]))
            except InvalidSignature:
                why = "bad signature"
            except (ValueError, KeyError, TypeError):
                why = "unreadable entry"
            if why:
                return {"ok": False, "entries": len(lines), "line": n, "reason": why}
            prev = e["hash"]
        if n != self.seq:
            return {"ok": False, "entries": n, "line": n + 1, "reason": f"{self.seq - n} entries missing from the end"}
        return {"ok": True, "entries": n}
