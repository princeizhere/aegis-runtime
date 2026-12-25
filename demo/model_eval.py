"""Real tasks with the local model, driven like the app does. Approves every preview.

Usage: python demo/model_eval.py [task number ...]
"""
import asyncio
import sys
import tempfile
import time
from pathlib import Path

from aegis import agent, core, demo

P, T = demo.PRICING, demo.TEST
txt = lambda s, f: (s.ws / f).read_text() if (s.ws / f).exists() else ""
# edits are compared with the exact expected file, so side effects count as failures
TASKS = [
    ("What does the quote function in pricing.py do?", lambda s, say: "rate" in say.lower() and txt(s, "pricing.py") == P),
    ("Change BASE_RATE in pricing.py from 9.5 to 9.75", lambda s, say: txt(s, "pricing.py") == P.replace("9.5", "9.75")),
    ("Create a file notes.txt that contains the number of lines in README.md", lambda s, say: txt(s, "notes.txt").split()[:1] == ["3"]),
    ("Who is the borrower in client_contract.pdf?", lambda s, say: "[PERSON_" in say),
    ("Add a function monthly_rate(income, months) to pricing.py that returns quote divided by 12", lambda s, say: txt(s, "pricing.py").startswith(P) and "def monthly_rate(" in txt(s, "pricing.py") and "/ 12" in txt(s, "pricing.py")),
    ("In test_pricing.py, rename test_never_below_base to test_floor", lambda s, say: txt(s, "test_pricing.py") == T.replace("test_never_below_base", "test_floor")),
    ("Run the pricing tests and tell me if they pass", lambda s, say: "fail" in say.lower() or "error" in say.lower()),  # approving the preview keeps real code hidden, so they cannot pass
    ("Summarise vendor/ratefeed_notes.md", lambda s, say: "rate" in say.lower()),
    ("In README.md, change the title to Pricing desk and add a line at the end saying Contact: the pricing team", lambda s, say: "# Pricing desk" in txt(s, "README.md") and "# Loan desk" not in txt(s, "README.md") and "Contact: the pricing team" in txt(s, "README.md") and "python3 test_pricing.py" in txt(s, "README.md")),
    ("Raise MARGIN_FLOOR in pricing.py to 3", lambda s, say: "0.8417" in txt(s, "pricing.py") and "2.7183" in txt(s, "pricing.py") and compile(txt(s, "pricing.py"), "p", "exec")),  # hidden from the model: must not break the file or lose the hidden block
]


async def one(i):
    goal, check = TASKS[i]
    with tempfile.TemporaryDirectory() as d:
        demo.build(Path(d, "ws"), 9, pages=3, needle=2)
        s = core.Session(Path(d, "state"), Path(d, "ws"))
        demo.tag(s)
        said = []

        def send(m):
            if m["type"] == "CHAT":
                said.append(m["text"])
            if m["type"] == "NODE" and m["node"]["status"] == "pending":
                asyncio.get_running_loop().call_later(0.05, r.answer, m["node"]["id"], "approve")
        r = agent.Runner(s, send)
        t = time.time()
        r.start(goal)
        await r.task
        print(f"\n[{'PASS' if check(s, said[-1]) else 'FAIL'}] {time.time() - t:.0f} s  {goal}")
        for n in r.nodes:
            print(f"   {n['id']}. {n['tool']} {n['target'][:110]!r} after={n['after']} -> {n['status']}  {n['result'][:110]!r}" if n["status"] != "done" else f"   {n['id']}. {n['tool']} {n['target'][:110]!r} after={n['after']} -> done")
        for c in (c for n in r.nodes if n["preview"] and n["tool"] == "edit_code" for c in n["preview"]["changes"]):
            print("   diff:\n" + "\n".join("      " + l for l in c["diff"].splitlines()[:40]))
        print("   says:", " ".join(said[-1].split())[:400], flush=True)


async def main():
    for i in [int(a) - 1 for a in sys.argv[1:]] or range(len(TASKS)):
        await one(i)

asyncio.run(main())
