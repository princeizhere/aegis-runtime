"""Sessions, labels and the tools the agent is allowed to use."""
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path

from . import pii, redact
from .audit import Audit
from .snapshot import Store

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "sandbox" / "aegis-run"
LEVELS = ("CONFIDENTIAL", "MASK_PDF", "NO_NETWORK")
TAINT, LEVEL = "user.aegis.tainted", "user.aegis.level"
MAX_OUT = 60_000


class Denied(Exception):
    """Refused by policy; the message is safe to show to the model."""


def xget(p, k):
    try:
        return os.getxattr(p, k, follow_symlinks=False).decode()
    except OSError:
        return None


def set_label(p: Path, key: str, value: str):
    mode = p.stat().st_mode & 0o777
    if not mode & 0o200:  # Git objects are read-only, and labels need write permission
        p.chmod(mode | 0o200)
    try:
        os.setxattr(p, key, value.encode())
    finally:
        if not mode & 0o200:
            p.chmod(mode)


def is_git_store(parts) -> bool:
    """.git/objects, submodule and bare stores, under any folder name: they always have this shape."""
    return "objects" in parts and (".git" in parts or re.fullmatch(r"[0-9a-f]{2}|pack|info", parts[-1]) is not None)


class Policy:
    """~/.aegis/policy.json, mirrored to file labels so a rename does not lose the rule."""

    def __init__(self, path: Path):
        self.path = path
        self.data = json.loads(path.read_text()) if path.exists() else {}
        self.data.setdefault("code_tokens", {"start": redact.START, "end": redact.END})
        for k in ("rules", "untrusted", "tool_paths", "protected"):
            self.data.setdefault(k, [])

    def save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2))
        tmp.replace(self.path)

    def set(self, path: Path, level: str | None):
        self.data["rules"] = [r for r in self.data["rules"] if r["path"] != str(path)]
        if level:
            if level not in LEVELS:
                raise ValueError(level)
            self.data["rules"].append({"path": str(path), "level": level, "block_network_on_read": True, "mask_pdf": level == "MASK_PDF"})
        files = [path] if path.is_file() else [Path(d, f) for d, _, fs in os.walk(path) for f in fs]
        for f in files:
            if f.is_symlink() or not f.is_file():
                continue
            if level:
                set_label(f, LEVEL, level)
            elif xget(f, LEVEL):
                os.removexattr(f, LEVEL)
        self.save()

    def set_untrusted(self, path: Path, on: bool):
        self.data["untrusted"] = [p for p in self.data["untrusted"] if p != str(path)] + ([str(path)] if on else [])
        self.save()

    def rule_level(self, path: Path):
        best = None
        for r in self.data["rules"]:
            if str(path) == r["path"] or str(path).startswith(r["path"] + "/"):
                if best is None or len(r["path"]) > len(best["path"]):
                    best = r
        if not best:
            return None
        return "MASK_PDF" if best.get("mask_pdf") else best["level"]

    def level(self, path: Path):
        return self.rule_level(path) or xget(path, LEVEL)

    def untrusted(self, path: Path):
        return path.suffix.lower() == ".pdf" or any(str(path) == p or str(path).startswith(p + "/") for p in self.data["untrusted"])


class Session:
    def __init__(self, home: Path, workspace: Path, emit=None, loopback_ports=()):
        self.id = uuid.uuid4().hex[:8]
        self.home, self.ws = home, workspace.resolve(strict=True)
        for bad in (Path.home(), Path("/")):
            if self.ws == bad:
                raise ValueError("open a project folder, not your home folder or /")
        if self.home.resolve().is_relative_to(self.ws):
            raise ValueError("the workspace contains Aegis's own state folder")
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.policy = Policy(home / "policy.json")
        self.audit = Audit(home)
        self.store = Store(home)
        self.vault = pii.Vault()
        self.run = home / "run" / self.id
        self.tmp = self.run / "tmp"
        self.tmp.mkdir(parents=True)
        self.tainted, self.taint_reason = False, ""
        self.untrusted = {}  # path -> text the model has seen from outside sources
        self.dry = {}
        self.ports = tuple(loopback_ports)
        self.lock = threading.RLock()
        self._emit = emit or (lambda e: None)
        self._views = {}

    # -- events ------------------------------------------------------------
    def event(self, type_, **data):
        e = self.audit.add(type_, session=self.id, **data)
        self._emit(e)
        return e

    def taint(self, why, logged=False):
        if not self.tainted:
            self.tainted, self.taint_reason = True, why
            if not logged:  # the supervisor already reported flips that happen inside a command
                self.event("TAINT_FLIP", reason=why)

    def state(self):
        return {"id": self.id, "workspace": str(self.ws), "tainted": self.tainted, "reason": self.taint_reason,
                "integrity": "UNTRUSTED" if self.untrusted else "TRUSTED", "sources": list(self.untrusted), "vault": len(self.vault.by_token)}

    def close(self):
        shutil.rmtree(self.run, ignore_errors=True)

    # -- paths and labels ----------------------------------------------------
    def path(self, p: str, must_exist=True) -> Path:
        q = Path(p)
        q = (q if q.is_absolute() else self.ws / q).resolve()
        if not q.is_relative_to(self.ws) or q == self.ws:
            raise Denied(f"{p} is outside the workspace")
        if ".git" in q.relative_to(self.ws).parts:
            raise Denied("Git internals are not editable through this tool")
        if must_exist and not q.is_file():
            raise Denied(f"{p} is not a file")
        return q

    def rel(self, p: Path):
        return str(p.relative_to(self.ws))

    def tree(self):
        out = []
        for d, dirs, files in os.walk(self.ws):
            dirs[:] = sorted(x for x in dirs if x not in (".git", "node_modules", "__pycache__", ".venv") and not Path(d, x).is_symlink())
            for name in dirs + sorted(files):
                p = Path(d, name)
                isdir = name in dirs
                badges = []
                if not p.is_symlink():
                    if lv := self.policy.level(p):
                        badges.append(lv)
                    if not isdir and xget(p, TAINT):
                        badges.append("TAINTED")
                    if not isdir and self.policy.untrusted(p):
                        badges.append("UNTRUSTED")
                    try:
                        if not isdir and self.view(p)[1]:
                            badges.append("BLOCKS")
                    except FileNotFoundError:
                        continue  # saved, moved or deleted while we were listing
                    except PermissionError:
                        badges.append("UNREADABLE")
                out.append({"path": self.rel(p), "dir": isdir, "badges": badges})
            if len(out) > 3000:
                break
        # folders first, each followed by its own contents
        kind = {e["path"]: e["dir"] for e in out}
        out.sort(key=lambda e: [(not kind.get("/".join(e["path"].split("/")[:i + 1]), False), x) for i, x in enumerate(e["path"].split("/"))])
        return out

    def view(self, p: Path):
        """(redacted text or None, regions). None means the file is fully hidden from view logic errors."""
        st = p.stat()
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, p.suffix)
        if key not in self._views:
            if st.st_size > redact.MAX_SCAN:
                found = redact.needs_withholding(p.read_bytes())
                self._views[key] = ("[AEGIS: file withheld: too large to redact]\n", [redact.Region(0, st.st_size, "withheld")]) if found else ("", [])
            else:
                data = p.read_bytes()
                if b"\0" in data[:8000]:
                    self._views[key] = ("", [])
                else:
                    try:
                        self._views[key] = redact.redact(data.decode("utf-8", "surrogateescape"), p.name)
                    except redact.RedactionError as e:
                        self._views[key] = (f"[AEGIS: file withheld: {e}]\n", [redact.Region(0, len(data), "withheld")])
        return self._views[key]

    def safe_text(self, text, rel):
        """Used for diffs shown in the app and to the model."""
        if self.policy.level(self.ws / rel) == "MASK_PDF":
            return "[masked document]"
        try:
            return redact.redact(text, rel)[0]
        except redact.RedactionError as e:
            return f"[AEGIS: withheld: {e}]"

    # -- tools ---------------------------------------------------------------
    def _note_source(self, p: Path, text: str):
        if self.policy.untrusted(p) and self.rel(p) not in self.untrusted:
            self.untrusted[self.rel(p)] = text
            self.event("UNTRUSTED_READ", path=self.rel(p))

    def list_files(self):
        return "\n".join(e["path"] + ("/" if e["dir"] else "") + (f"  [{', '.join(e['badges'])}]" if e["badges"] else "") for e in self.tree())

    def read_code(self, path: str) -> dict:
        with self.lock:
            p = self.path(path)
            level = self.policy.level(p)
            if p.suffix.lower() == ".pdf" or level == "MASK_PDF":
                raise Denied("use read_pdf for documents")
            if p.stat().st_size > redact.MAX_SCAN or b"\0" in p.read_bytes()[:8000]:
                raise Denied("binary or very large file")
            text, rs = self.view(p)
            if level or xget(p, TAINT):
                self.taint(self.rel(p))
            if rs:
                self.event("CODE_BLOCK_SKIPPED", path=self.rel(p), blocks=[r.token for r in rs])
            text = text.encode("utf-8", "replace").decode()
            self._note_source(p, text)
            return {"path": self.rel(p), "text": text, "redacted": [r.token for r in rs]}

    def write_code(self, path: str, content: str) -> dict:
        with self.lock:
            p = self.path(path, must_exist=False)
            if p.exists() and not p.is_file():
                raise Denied(f"{path} is not a regular file")
            if self.policy.level(p) == "MASK_PDF":
                raise Denied("masked documents are read-only")
            old = p.read_bytes().decode("utf-8", "surrogateescape") if p.exists() else ""
            try:
                merged = redact.restore(content, old, p.name)
            except redact.RedactionError as e:
                self.event("EDIT_REFUSED", path=self.rel(p), reason=str(e))
                raise Denied(str(e))
            p.parent.mkdir(parents=True, exist_ok=True)
            mode = p.stat().st_mode & 0o777 if p.exists() else 0o644
            keep = {k: v for k in (TAINT, LEVEL) if p.exists() and (v := xget(p, k))}
            tmp = p.with_name(f".{p.name}.{uuid.uuid4().hex[:6]}.aegis")
            tmp.write_bytes(merged.encode("utf-8", "surrogateescape"))
            tmp.chmod(mode)
            if self.tainted:
                keep[TAINT] = "1"
            for k, v in keep.items():
                os.setxattr(tmp, k, v.encode())
            tmp.replace(p)
            n = len(redact.regions(old, p.name))
            self.event("FILE_WRITTEN", path=self.rel(p), restored_blocks=n, stamped=self.tainted)
            return {"path": self.rel(p), "restored_blocks": n}

    def read_pdf(self, path: str, triage=True) -> dict:
        with self.lock:
            p = self.path(path)
            pages = pii.pdf_pages(p)
            stats = {"pages": len(pages), "scanned": 0, "masked": 0}
            level = self.policy.level(p)
            if level == "MASK_PDF":
                try:
                    r = pii.mask_pages(pages, self.vault, triage)
                except Exception as e:  # never fall back to showing raw text
                    raise Denied(f"masking model unavailable, document withheld ({type(e).__name__}: {str(e)[:120]})")
                pages, stats = r["pages"], r["stats"]
                self.event("PDF_MASKED", path=self.rel(p), **stats)
            elif level or xget(p, TAINT):
                self.taint(self.rel(p))
            text = "\n\n".join(f"--- page {i} ---\n{t}" for i, t in enumerate(pages, 1))
            self._note_source(p, text)
            return {"path": self.rel(p), "text": text, "stats": stats}

    def _rules(self, root: Path, reveal: bool, d: Path):
        """Compile labels for the supervisor. Every file is checked, including hidden folders."""
        lines, hidden = [], []

        def unreadable(e):  # a folder we cannot look into could hide a protected file
            raise Denied(f"cannot check {e.filename} for protected files; fix its permissions first")
        objects = []
        for base, _, files in os.walk(root, onerror=unreadable):
            git = is_git_store(Path(base).relative_to(root).parts)
            for name in files:
                p = Path(base, name)
                if p.is_symlink() or not p.is_file():
                    continue
                if git:
                    objects.append(p)
                    continue
                home = self.ws / p.relative_to(root)
                level = self.policy.rule_level(home) or xget(p, LEVEL)
                if level and xget(p, LEVEL) != level:
                    set_label(p, LEVEL, level)
                if "\t" in str(p) or "\n" in str(p):
                    if level:
                        raise Denied(f"unsupported character in the name of a protected file: {str(p)!r}")
                    continue
                if level == "MASK_PDF":
                    lines.append(f"deny\t{p}")
                    continue
                try:
                    text, rs = self.view(p)
                    raw = p.read_bytes().decode("utf-8", "surrogateescape") if rs else ""
                except PermissionError as e:
                    unreadable(e)
                hidden += [raw[r.start:r.end] for r in rs if r.kind != "withheld"]
                if rs and reveal and rs[0].kind != "withheld":
                    lines.append(f"conf\t{p}")
                elif rs:
                    v = d / f"view{len(lines)}"
                    v.write_bytes(text.encode("utf-8", "surrogateescape"))
                    lines.append(f"view\t{p}\t{v}")
                    if level:
                        lines.append(f"conf\t{p}")
                elif level:
                    lines.append(f"conf\t{p}")
        # Git keeps old copies of every file. Once a project has held anything protected, reading its
        # history taints. This is remembered, so deleting the file or its label does not undo it.
        if (lines or hidden) and str(self.ws) not in self.policy.data["protected"]:
            self.policy.data["protected"].append(str(self.ws))
            self.policy.save()
        if str(self.ws) in self.policy.data["protected"]:
            for o in objects:
                if not xget(o, LEVEL):
                    set_label(o, LEVEL, "CONFIDENTIAL")
        f = d / "rules"
        f.write_text("\n".join(lines) + "\n", errors="surrogateescape")
        return f, hidden

    def _exec(self, cmd: str, root: Path, tmp: Path, no_net: bool, reveal: bool, timeout: int, live: bool) -> dict:
        d = self.run / f"x{uuid.uuid4().hex[:6]}"
        d.mkdir()
        rules, hidden = self._rules(root, reveal, d)
        r, w = os.pipe()
        node = Path(shutil.which("node") or "/usr/bin/node").resolve()
        ro = [str(node.parent.parent)] if not node.is_relative_to("/usr") and node.exists() else []
        ro += [p for p in self.policy.data["tool_paths"] if Path(p).is_dir()]
        args = [str(RUNNER), "--rw", str(root), "--rw", str(tmp), "--rules", str(rules), "--events-fd", str(w), "--timeout", str(timeout)]
        for p in ro:
            args += ["--ro", p]
        for port in self.ports:
            args += ["--loopback-port", str(port)]
        if self.tainted:
            args.append("--tainted")
        if no_net:
            args.append("--no-net")
        env = {"PATH": ":".join([p + "/bin" for p in ro] + ["/usr/local/bin:/usr/bin:/bin"]), "HOME": str(tmp), "TMPDIR": str(tmp), "LANG": "C.UTF-8",
               "TERM": "dumb", "PYTHONDONTWRITEBYTECODE": "1", "GIT_AUTHOR_NAME": "Aegis sandbox", "GIT_AUTHOR_EMAIL": "sandbox@localhost",
               "GIT_COMMITTER_NAME": "Aegis sandbox", "GIT_COMMITTER_EMAIL": "sandbox@localhost",
               # labels and preview copies change ctime and inode; without this Git thinks every file was edited
               "GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "core.trustctime", "GIT_CONFIG_VALUE_0": "false",
               "GIT_CONFIG_KEY_1": "core.checkstat", "GIT_CONFIG_VALUE_1": "minimal"}
        t0, events, buf, size = time.perf_counter(), [], [], 0
        p = subprocess.Popen(args + ["--", "/bin/bash", "-c", cmd], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, pass_fds=(w,))
        os.close(w)

        def watch():
            with os.fdopen(r, errors="replace") as f:
                for line in f:
                    e = json.loads(line)
                    events.append(e)
                    if e["type"] not in ("RUN_START", "RUN_END") and len(events) < 300:
                        self.event(e["type"], detail=e["detail"].replace(str(root), "."), process=e["comm"], dry_run=not live)

        th = threading.Thread(target=watch)
        th.start()
        while chunk := p.stdout.read1(65536):
            if size < MAX_OUT:
                buf.append(chunk)
            size += len(chunk)
        code = p.wait()
        th.join()
        shutil.rmtree(d)
        out = b"".join(buf)[:MAX_OUT].decode("utf-8", "replace") + ("\n[output cut]" if size > MAX_OUT else "")
        out, n = redact.scrub(out, hidden)
        out, m = self.vault.mask_known(out) if self.vault.by_token else (out, 0)
        if not events or events[-1]["type"] != "RUN_END":
            raise RuntimeError(f"sandbox failed: {out[-400:]}")
        return {"exit": code, "output": out, "scrubbed": n + m, "tainted": "state=TAINTED" in events[-1]["detail"],
                "why": next((e["detail"].replace(str(root), ".").split(" (cut ")[0] for e in events if e["type"] == "TAINT_FLIP"), ""),
                "blocked": [e["detail"] for e in events if e["type"] == "NET_BLOCKED"][:20],
                "denied": [e["detail"].replace(str(root), ".") for e in events if e["type"] == "FILE_DENIED"][:20],
                "views": sorted({e["detail"].replace(str(root), ".") for e in events if e["type"] == "VIEW_SERVED"}),
                "ms": round((time.perf_counter() - t0) * 1000)}

    def _snap(self, root: Path) -> str:
        try:
            return self.store.take(root)
        except PermissionError as e:
            raise Denied(f"cannot read {e.filename}; fix its permissions first (chmod u+rwX)")

    def run_shell(self, cmd: str, reveal=False, timeout=60) -> dict:
        """Run for real in the workspace. `reveal` (user approval only) gives programs the real
        protected code; the session is then tainted and has no network."""
        with self.lock:
            before = self._snap(self.ws)
            r = self._exec(cmd, self.ws, self.tmp, False, reveal, timeout, True)
            if r["tainted"]:
                self.taint(r["why"] or "shell command", logged=bool(r["why"]))
            r["changes"] = self.store.diff(before, self._snap(self.ws), self.safe_text)
            r["before"] = before
            self.event("SHELL", cmd=cmd[:400], exit=r["exit"], reveal=reveal, tainted=self.tainted)
            return r

    def dry_run(self, cmd: str, reveal=False, timeout=60) -> dict:
        """Run in a sealed copy with no network. Nothing reaches the workspace, or the model, until commit."""
        with self.lock:
            base, key = self._snap(self.ws), uuid.uuid4().hex[:8]
            root = self.run / f"dry-{key}" / self.ws.name
            tmp = root.parent / "tmp"
            root.mkdir(parents=True)
            tmp.mkdir()
            self.store.apply(base, root)
            for rel, e in self.store.tree(base).items():  # same times as the originals, so make and Git behave the same
                if e["t"] == "f":
                    st = (self.ws / rel).lstat()
                    os.utime(root / rel, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
            r = self._exec(cmd.replace(str(self.ws), str(root)), root, tmp, True, reveal, timeout, False)
            after = self._snap(root)
            r["changes"] = self.store.diff(base, after, self.safe_text)
            r["suspect"] = self.attribute(cmd, r["blocked"])
            shutil.rmtree(root.parent)
            self.dry[key] = (base, after, r["tainted"], r["why"], cmd)
            self.event("DRY_RUN", id=key, cmd=cmd[:400], exit=r["exit"], files=len(r["changes"]), blocked=len(r["blocked"]))
            return {**r, "id": key, "before": base}

    def commit(self, key: str):
        with self.lock:
            base, after, tainted, why, cmd = self.dry.pop(key)
            if self._snap(self.ws) != base:
                raise Denied("the workspace changed since this preview; run the preview again")
            self.store.apply(after, self.ws)
            if tainted:
                self.taint(why)  # the preview was separate; this is when the session itself changes
            self.event("DRY_RUN_COMMIT", id=key, cmd=cmd[:400])

    def discard(self, key: str):
        if self.dry.pop(key, None):
            self.event("DRY_RUN_DISCARD", id=key)

    def rollback(self, sid: str) -> dict:
        """Restore files. The session stays tainted: undoing files does not undo what was read."""
        with self.lock:
            if not re.fullmatch(r"[0-9a-f]{16}", sid) or not (self.store.snaps / sid).exists():
                raise Denied("unknown checkpoint")
            now = self._snap(self.ws)
            changes = self.store.diff(now, sid, self.safe_text)
            self.store.apply(sid, self.ws)
            self.event("ROLLBACK", to=sid, undo=now, files=len(changes))
            return {"undo": now, "changes": changes}

    def label(self, path: str, level: str | None):
        p = (self.ws / path).resolve()
        if not p.is_relative_to(self.ws) or p.is_symlink():
            raise Denied("outside the workspace")
        self.policy.set(p, level)
        self.event("FILE_TAGGED", path=path, level=level or "none")

    def release(self, path: str):
        """User decision that a stamped file is safe to share."""
        p = self.path(path)
        if xget(p, TAINT):
            os.removexattr(p, TAINT)
        self.event("USER_RELEASE", path=self.rel(p))

    def attribute(self, cmd: str, blocked=()) -> dict | None:
        """Which outside document does this command echo? Textual evidence, not proof."""
        ignore = re.compile(r"^(?:127\.0\.0\.53|0\.0\.0\.0)$")
        words = {w.strip(".,;:'\"()").lower() for w in re.findall(r"https?://[^\s'\"|;)]+|\b[\w-]+(?:\.[\w-]+){1,}(?::\d+)?\b", cmd + " " + " ".join(blocked))}
        words = {w for w in words if len(w) >= 7 and not ignore.match(w) and not (self.ws / w).exists()}
        best = None
        for src, text in self.untrusted.items():
            low = text.lower()
            hits = sorted((w for w in words if w in low), key=len, reverse=True)
            if not hits:  # otherwise look for a copied run of the command itself
                c = " ".join(cmd.lower().split())
                flat = " ".join(low.split())
                hits = [c[i:i + 24] for i in range(0, max(0, len(c) - 24), 8) if c[i:i + 24] in flat][:1]
            if hits and (best is None or len(hits[0]) > len(best["match"])):
                best = {"path": src, "match": hits[0]}
        return best
