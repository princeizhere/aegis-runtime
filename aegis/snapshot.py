"""Workspace checkpoints in a content-addressed store (works without OverlayFS or root)."""
import difflib
import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

LABELS = ("user.aegis.tainted", "user.aegis.level")
LIMIT = 500_000_000


def labels(path) -> dict:
    out = {}
    for k in LABELS:
        try:
            out[k] = os.getxattr(path, k, follow_symlinks=False).decode()
        except OSError:
            pass
    return out


class Store:
    def __init__(self, home: Path):
        self.objects, self.snaps = home / "objects", home / "snapshots"
        self.objects.mkdir(parents=True, exist_ok=True)
        self.snaps.mkdir(exist_ok=True)
        self.cache = {}

    def _put(self, p: Path, st) -> str:
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        sha = self.cache.get(key)
        if sha and (self.objects / sha).exists():
            return sha
        h = hashlib.sha256()
        tmp = self.objects / f".tmp-{os.getpid()}-{os.urandom(4).hex()}"
        with open(p, "rb") as src, open(tmp, "wb") as dst:
            while chunk := src.read(1 << 20):
                h.update(chunk)
                dst.write(chunk)
        sha = h.hexdigest()
        os.replace(tmp, self.objects / sha)
        self.cache[key] = sha
        return sha

    def take(self, root: Path) -> str:
        tree, total = {}, 0

        def unreadable(e):  # leaving something out would make a later rollback delete it
            raise e
        for d, dirs, files in os.walk(root, onerror=unreadable):
            for name in dirs + files:
                p = Path(d, name)
                st, rel = p.lstat(), str(p.relative_to(root))
                if stat.S_ISLNK(st.st_mode):
                    tree[rel] = {"t": "l", "to": os.readlink(p)}
                elif stat.S_ISDIR(st.st_mode):
                    tree[rel] = {"t": "d", "m": st.st_mode & 0o777}
                elif stat.S_ISREG(st.st_mode):
                    total += st.st_size
                    if total > LIMIT:
                        raise RuntimeError("workspace is over 500 MB; open a smaller folder")
                    tree[rel] = {"t": "f", "m": st.st_mode & 0o777, "h": self._put(p, st), "x": labels(p)}
        blob = json.dumps(tree, sort_keys=True).encode()
        sid = hashlib.sha256(blob).hexdigest()[:16]
        (self.snaps / sid).write_bytes(blob)
        return sid

    def tree(self, sid: str) -> dict:
        return json.loads((self.snaps / sid).read_bytes())

    def apply(self, sid: str, root: Path):
        """Make root match the snapshot. Links are never followed, so nothing outside root is touched."""
        want, have = self.tree(sid), self.tree(self.take(root))
        for rel in sorted(have, reverse=True):
            if want.get(rel) != have[rel] and not (have[rel]["t"] == "d" and want.get(rel, {}).get("t") == "d"):
                p = root / rel
                if have[rel]["t"] == "d":
                    shutil.rmtree(p) if not p.is_symlink() else p.unlink()
                elif p.is_symlink() or p.exists():
                    p.unlink()
        for rel in sorted(want):
            e, p = want[rel], root / rel
            if e == have.get(rel):
                continue
            if e["t"] == "d":
                if p.is_symlink():
                    raise RuntimeError(f"{rel} was replaced by a link during the restore; nothing more was written")
                p.mkdir(exist_ok=True)
                p.chmod(e["m"])
            elif e["t"] == "l":
                os.symlink(e["to"], p)
            else:
                shutil.copyfile(self.objects / e["h"], p)
                p.chmod(e["m"] | 0o200)
                for k, v in e["x"].items():
                    os.setxattr(p, k, v.encode())
                p.chmod(e["m"])

    def text(self, entry, view=None, rel=""):
        if not entry or entry["t"] != "f":
            return ""
        data = (self.objects / entry["h"]).read_bytes()
        if b"\0" in data[:8000] or len(data) > 400_000:
            return None
        s = data.decode("utf-8", "replace")
        return view(s, rel) if view else s

    def diff(self, a: str, b: str, view=None) -> list[dict]:
        A, B, out = self.tree(a), self.tree(b), []
        for rel in sorted(A.keys() | B.keys()):
            x, y = A.get(rel), B.get(rel)
            if x == y or "d" in ((x or y)["t"], (y or x)["t"]):
                continue
            kind = "added" if not x else "deleted" if not y else "modified"
            if x and y and {**x, "x": 0} == {**y, "x": 0}:
                kind = "relabelled"
            s, t = self.text(x, view, rel), self.text(y, view, rel)
            d = "(binary or large file)" if s is None or t is None else "\n".join(
                list(difflib.unified_diff(s.splitlines(), t.splitlines(), "before", "after", lineterm=""))[2:400])
            out.append({"path": rel, "change": kind, "diff": d, "tainted": bool(y and y.get("x", {}).get(LABELS[0])),
                        "git_internal": rel.split("/")[0] == ".git"})
        return out
