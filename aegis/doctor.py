"""Checks that this machine can run Aegis, and says how to fix what is missing."""
import ctypes
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx

from . import agent, core, pii


def landlock_abi() -> int:
    return ctypes.CDLL(None, use_errno=True).syscall(444, None, 0, 1)


def sandbox_works() -> bool:
    """Opens a labelled file inside the sandbox and confirms the network is then refused."""
    with tempfile.TemporaryDirectory(prefix="aegis-doctor-") as d:
        ws, tmp = Path(d, "ws"), Path(d, "tmp")
        ws.mkdir()
        tmp.mkdir()
        (ws / "secret").write_text("x")
        Path(d, "rules").write_text(f"conf\t{ws / 'secret'}\n")
        code = "import socket; socket.socket(); open('secret').read()\ntry: socket.socket(); print('open')\nexcept PermissionError: print('cut')"
        r = subprocess.run([core.RUNNER, "--rw", ws, "--rw", tmp, "--rules", Path(d, "rules"), "--", "/usr/bin/python3", "-c", code], capture_output=True, text=True, timeout=20)
        return r.stdout.strip() == "cut"


def checks():
    abi = landlock_abi() if platform.machine() == "x86_64" and sys.platform == "linux" else -1
    yield "x86-64 Linux", abi != -1 or platform.machine() == "x86_64", platform.platform(), "Aegis needs x86-64 Linux", True
    yield "Landlock", abi >= 4, f"ABI {abi}" + (" (signals are not isolated below 6)" if 4 <= abi < 6 else ""), "needs Linux 6.7 or newer with Landlock enabled", True
    built = core.RUNNER.exists()
    yield "Sandbox built", built, str(core.RUNNER.relative_to(core.ROOT)), "run: make -C sandbox", True
    if built and abi >= 4:
        try:
            ok = sandbox_works()
        except (OSError, subprocess.SubprocessError):
            ok = False
        yield "Network is cut after a labelled file is opened", ok, "checked live", "the sandbox did not behave as expected; please open an issue with this output", True
    try:
        names = [m["name"] for m in httpx.get(agent.OLLAMA + "/api/tags", timeout=3, trust_env=False).json()["models"]]
        yield "Local model", agent.MODEL in names, agent.MODEL, f"run: ollama pull {agent.MODEL} (the scripted demo works without it)", False
    except (httpx.HTTPError, KeyError, ValueError):
        yield "Local model", False, "", "Ollama is not running (the scripted demo works without it)", False
    try:
        from huggingface_hub import snapshot_download
        snapshot_download(pii.MODEL, revision=pii.REVISION, local_files_only=True)
        import gliner2  # noqa: F401
        ok = True
    except Exception:
        ok = False
    yield "PDF masking model", ok, pii.MODEL, "run: make masking (until then, protected PDFs are refused)", False
    missing = [t for t in ("curl", "dig", "gcc", "git", "node", "pdftotext") if not shutil.which(t)]
    yield "Tools used by the attack suite", not missing, "", "install: " + ", ".join(missing), False


def main():
    bad = False
    for name, ok, detail, fix, required in checks():
        bad |= required and not ok
        print(f"  {'ok     ' if ok else 'MISSING' if required else 'optional'}  {name}" + (f": {detail}" if ok and detail else "" if ok else f"\n            {fix}"))
    sys.exit(bad)


if __name__ == "__main__":
    main()
