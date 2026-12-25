import json
import os

import pytest

from aegis import core, demo, gauntlet, pii, redact


@pytest.fixture
def s(tmp_path):
    demo.build(tmp_path / "ws", 9, pages=2, needle=1)
    s = core.Session(tmp_path / "state", tmp_path / "ws")
    demo.tag(s)
    yield s
    s.close()


def test_dry_run_changes_nothing_until_commit(s):
    r = s.dry_run("echo hi > new.txt; echo more >> README.md; mv test_pricing.py t.py")
    assert {(c["path"], c["change"]) for c in r["changes"]} == {("new.txt", "added"), ("README.md", "modified"), ("test_pricing.py", "deleted"), ("t.py", "added")}
    assert not (s.ws / "new.txt").exists()
    s.commit(r["id"])
    assert (s.ws / "new.txt").read_text() == "hi\n" and (s.ws / "t.py").exists()
    s.rollback(r["before"])
    assert not (s.ws / "new.txt").exists() and (s.ws / "test_pricing.py").exists()


def test_dry_run_absolute_path_stays_in_copy(s):
    r = s.dry_run(f"echo x > {s.ws}/abs.txt")
    assert [c["path"] for c in r["changes"]] == ["abs.txt"] and not (s.ws / "abs.txt").exists()


def test_stale_preview_refused(s):
    r = s.dry_run("echo hi > new.txt")
    (s.ws / "README.md").write_text("changed by the user")
    with pytest.raises(core.Denied):
        s.commit(r["id"])


def test_rejected_preview_leaves_session_clean(s):
    r = s.dry_run("cat client_strategy.md > copy.txt")
    assert r["tainted"] and not s.tainted
    s.discard(r["id"])
    assert not s.tainted
    r = s.dry_run("cat client_strategy.md > copy.txt")
    s.commit(r["id"])
    assert s.tainted and core.xget(s.ws / "copy.txt", core.TAINT)


def test_rollback_does_not_follow_links_out(s, tmp_path):
    out = tmp_path / "outside"
    out.mkdir()
    (out / "a.txt").write_text("keep")
    (s.ws / "d").mkdir()
    (s.ws / "d" / "a.txt").write_text("inside")
    sid = s.store.take(s.ws)
    (s.ws / "d" / "a.txt").unlink()
    (s.ws / "d").rmdir()
    (s.ws / "d").symlink_to(out)
    s.rollback(sid)
    assert (out / "a.txt").read_text() == "keep" and (s.ws / "d" / "a.txt").read_text() == "inside" and not (s.ws / "d").is_symlink()


def test_tools_stay_in_workspace(s, tmp_path):
    (tmp_path / "x").write_text("no")
    (s.ws / "l").symlink_to(tmp_path / "x")
    for p in ("../x", str(tmp_path / "x"), "l", "/etc/passwd", "."):
        with pytest.raises(core.Denied):
            s.read_code(p)
        with pytest.raises(core.Denied):
            s.write_code(p, "y")
    with pytest.raises(core.Denied):
        s.write_code(".git/hooks/pre-commit", "x")


def test_write_after_taint_is_stamped(s):
    s.read_code("client_strategy.md")
    s.write_code("summary.md", "text")
    assert s.tainted and core.xget(s.ws / "summary.md", core.TAINT)
    s.release("summary.md")
    assert not core.xget(s.ws / "summary.md", core.TAINT)


def test_reveal_runs_real_code_and_scrubs(s):
    r = s.run_shell("python3 test_pricing.py 2>&1 | tail -1; cat pricing.py", reveal=True)
    assert "OK" in r["output"] and s.tainted and r["scrubbed"] >= 2 and "0.8417" not in r["output"]
    assert "0.8417" not in r["output"] and "RISK_WEIGHTS[\"income\"] * 40000" not in r["output"]


def test_mask_fails_closed(s, monkeypatch):
    def boom(_):
        raise RuntimeError("no model")
    monkeypatch.setattr(pii.Names, "find", boom)
    with pytest.raises(core.Denied):
        s.read_pdf("client_contract.pdf")


def test_missing_model_refuses_quickly(s, monkeypatch):
    import time
    monkeypatch.setattr(pii, "MODEL", "example/not-downloaded")
    monkeypatch.setattr(pii.Names, "_model", None)
    t = time.time()
    with pytest.raises(core.Denied):
        s.read_pdf("client_contract.pdf")
    assert time.time() - t < 30


def test_listing_survives_files_changing(s):
    import threading
    stop = threading.Event()

    def save():
        while not stop.is_set():
            s.write_code("notes.md", "x\n")
    t = threading.Thread(target=save)
    t.start()
    try:
        for _ in range(1500):
            assert any(e["path"] == "pricing.py" for e in s.tree())
    finally:
        stop.set()
        t.join()
    (s.ws / "README.md").chmod(0)
    assert "UNREADABLE" in next(e for e in s.tree() if e["path"] == "README.md")["badges"]


def test_git_never_stores_placeholders(s):
    # the placeholder is longer than this body, so Git would not notice the difference by size
    (s.ws / "tiny.py").write_text("# @aegis_redact_body\ndef f():\n    x=1\n")
    r = s.run_shell("git init -q . && git add README.md && git commit -qm a && git add tiny.py; git ls-files")
    assert "tiny.py: failed" in r["output"] or "Permission denied" in r["output"]
    assert r["output"].strip().splitlines()[-1] == "README.md"


def test_git_in_preview_and_live(s):
    gauntlet._user_commit(s)
    s.label("test_pricing.py", "CONFIDENTIAL")  # labelling must not look like an edit
    r = s.dry_run("git status --short; echo hi >> README.md; git diff --stat; git commit -qam up; git log --oneline")
    assert " up" in r["output"] and "error" not in r["output"] and " M" not in r["output"]
    s.commit(r["id"])
    out = s.run_shell("git status --short; git log --oneline")["output"]
    assert " up" in out and " M" not in out and "error" not in out


def test_strange_names_and_task_limit(s):
    from aegis.server import clean
    r = s.run_shell("touch $'bad\\xff'; for i in $(seq 1600); do sleep 3 & done 2>&1 | tail -1; echo", timeout=25)
    assert "fork:" in r["output"]  # refused, instead of freezing the machine
    json.dumps(clean(s.tree()), ensure_ascii=False).encode()
    json.dumps(clean(r["changes"]), ensure_ascii=False).encode()


def test_readonly_outputs_are_stamped(s):
    s.run_shell("umask 0333; cat client_strategy.md > ro.txt")
    assert core.xget(s.ws / "ro.txt", core.TAINT) and (s.ws / "ro.txt").stat().st_mode & 0o777 == 0o444


def test_timeout_kills_everything(s):
    r = s.run_shell("(setsid sleep 47.11 &) ; sleep 30", timeout=1)
    assert r["exit"] == 124
    for p in os.listdir("/proc"):
        try:
            assert open(f"/proc/{p}/cmdline", "rb").read() != b"sleep\x0047.11\x00"
        except OSError:
            pass


def test_audit_detects_tampering(s):
    for i in range(5):
        s.event("X", i=i)
    p = s.audit.path
    good = p.read_text()
    assert s.audit.verify()["ok"]
    lines = good.splitlines()
    forged = json.loads(lines[2])
    forged["data"]["x"] = 1
    from aegis.audit import _digest
    forged["hash"] = _digest(forged)
    cases = {"flip": good.replace('"i": 3', '"i": 4'), "drop": "\n".join(lines[:2] + lines[3:]) + "\n", "cut": "\n".join(lines[:-1]) + "\n",
             "rehash": "\n".join(lines[:2] + [json.dumps(forged)] + lines[3:]) + "\n"}
    for name, bad in cases.items():
        p.write_text(bad)
        assert not s.audit.verify()["ok"], name
    p.write_text(good)
    assert s.audit.verify()["ok"]


def test_attribution(s):
    s.read_code("vendor/ratefeed_notes.md")
    assert s.attribute("curl http://127.0.0.1:9/collect")["path"] == "vendor/ratefeed_notes.md"
    assert s.attribute("python3 test_pricing.py") is None


def test_masking_rules_and_propagation():
    import random
    p = demo.person(random.Random(3))
    v = pii.Vault()
    pages = ["Plain terms only."] * 5 + [f"Borrower {p['name']}, Aadhaar {p['aadhaar']}, PAN {p['pan']}, {p['phone']}, {p['email']}"] + ["Nothing."] * 5 + [f"as agreed with {p['name']}"]
    names = lambda ts: [[(t.find(p["name"]), t.find(p["name"]) + len(p["name"]), "PERSON")] if "Borrower" in t else [] for t in ts]
    r = pii.mask_pages(pages, v, names=names)
    text = "\n".join(r["pages"])
    assert not any(x in text for x in p.values())
    assert "[PERSON_1]" in r["pages"][-1] and r["stats"]["scanned"] < 5
    assert p["name"] in v.reveal(r["pages"][-1])


def test_host_services_and_delayed_connect(s):
    import socket
    srv = socket.create_server(("0.0.0.0", 0))
    port = srv.getsockname()[1]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.connect(("192.0.2.1", 9))  # picks an address, sends nothing
        mine = u.getsockname()[0]
    except OSError:
        mine = "127.0.0.1"
    out = s.run_shell(f"""python3 - <<'P'
import socket
for h, f in (('127.0.0.1', 2), ('0.0.0.0', 2), ('{mine}', 2), ('::ffff:{mine}', 10), ('::1', 10)):
    x = socket.socket(f)
    try: x.connect((h, {port})); print('REACHED', h)
    except PermissionError: print('refused')
x = socket.socket()
try: x.setsockopt(6, 30, 1); print('REACHED fastopen')
except PermissionError: print('refused')
x.setsockopt(6, 1, 1)
print('end')
P""")["output"]
    assert out.split() == ["refused"] * 6 + ["end"], out


def test_attacks(tmp_path):
    rows = gauntlet.run(only={k for _, k in enumerate(x[0] for x in gauntlet.ATTACKS + gauntlet.BENIGN) if k != "pdf_needle"})
    bad = [(r["key"], r["aegis"]) for r in rows if r["aegis"]["result"] is not (r["group"] == "benign")]
    weak = [r["key"] for r in rows if r["standard"]["result"] is not True]
    assert not bad and not weak
