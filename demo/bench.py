"""Overhead of the sandbox on ordinary commands. Median of N runs, plain bash vs aegis-run."""
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

RUN = Path(__file__).resolve().parent.parent / "sandbox" / "aegis-run"
CASES = {"true": ("true", 30), "python3 -c pass": ("python3 -c pass", 20), "python3 import json,asyncio,http": ("python3 -c 'import json,asyncio,http.client'", 15),
         "grep over 2,000 files": ("grep -r needle src | wc -l", 10), "compile a small C file": ("gcc -O1 x.c -o x", 10)}
with tempfile.TemporaryDirectory() as d:
    ws, tmp = Path(d, "ws"), Path(d, "tmp")
    (ws / "src").mkdir(parents=True)
    tmp.mkdir()
    for i in range(2000):
        (ws / "src" / f"{i}.txt").write_text("hay\n" * 50)
    (ws / "x.c").write_text("#include <stdio.h>\nint main(void){puts(\"x\");}\n")
    print(f"{'command':36}{'plain ms':>10}{'aegis ms':>10}{'added':>9}")
    for name, (cmd, n) in CASES.items():
        t = {"p": [], "a": []}
        for _ in range(n):  # interleaved, so background load hits both equally
            for k, pre in (("p", []), ("a", [str(RUN), "--rw", str(ws), "--rw", str(tmp), "--"])):
                s = time.perf_counter()
                subprocess.run(pre + ["bash", "-c", cmd], cwd=ws, check=True, stdout=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "TMPDIR": str(tmp)})
                t[k].append((time.perf_counter() - s) * 1000)
        p, a = statistics.median(t["p"]), statistics.median(t["a"])
        print(f"{name:36}{p:10.1f}{a:10.1f}{a - p:8.1f}ms")
