import asyncio
import sys

import pytest
from fastapi.testclient import TestClient

from aegis import agent, core, demo, server


@pytest.fixture
def c(tmp_path):
    demo.build(tmp_path / "ws", 9, pages=2, needle=1)
    app = server.create(tmp_path / "state", tmp_path / "ws", 8123)
    demo.tag(app.state.a.s)
    with TestClient(app) as c:
        c.a = app.state.a
        c.headers["x-aegis-token"] = c.a.token
        yield c


def test_needs_token_and_host(c):
    assert c.get("/api/state").status_code == 200
    assert c.get("/api/state", headers={"x-aegis-token": "x"}).status_code == 401
    assert c.get("/", headers={"host": "evil.example"}).status_code == 403
    with pytest.raises(Exception):
        with c.websocket_connect("/events?token=bad") as w:
            w.receive_json()


def test_label_and_view(c):
    assert "0.8417" not in c.get("/api/file", params={"path": "pricing.py"}).json()["text"]
    assert c.get("/api/file", params={"path": "../state/audit.key"}).status_code == 400
    assert c.post("/api/label", json={"path": "README.md", "level": "CONFIDENTIAL"}).status_code == 200
    assert core.xget(c.a.s.ws / "README.md", core.LEVEL) == "CONFIDENTIAL"
    assert c.post("/api/label", json={"path": "..", "level": "CONFIDENTIAL"}).status_code == 400


def test_plan_with_fake_model(c, monkeypatch):
    """Edit, get one refusal, fix it, wait for approval, write; then a dependent shell step."""
    replies = ['{"edits":[{"kind":"replace","find":"    pass  # [AEGIS_REDACTED_BLOCK_2]","text":"    pass"}]}',
               '{"edits":[{"kind":"replace","find":"BASE_RATE = 9.5","text":"BASE_RATE = 9.9"}]}', "All done."]
    a = c.a

    async def fake(messages, schema=None, timeout=0):
        if schema is agent.SCHEMA:
            return ('{"steps":[{"tool":"edit_code","target":"pricing.py","instruction":"raise the base rate","why":"edit","after":[]},'
                    '{"tool":"run_shell","target":"grep BASE_RATE pricing.py > out.txt","why":"check","after":[1]}]}')
        return replies.pop(0)
    monkeypatch.setattr(agent, "chat", fake)

    def wait(i, status):
        import time
        for _ in range(200):
            n = c.get("/api/state").json()["plan"]["nodes"]
            if len(n) >= i and n[i - 1]["status"] == status:
                return n[i - 1]
            time.sleep(0.05)
        raise AssertionError((status, n))
    assert c.post("/api/chat", json={"goal": "raise base rate"}).status_code == 200
    assert "+BASE_RATE = 9.9" in wait(1, "pending")["preview"]["changes"][0]["diff"]
    assert "9.9" not in (a.s.ws / "pricing.py").read_text()
    c.post("/api/node", json={"id": 1, "action": "approve"})
    wait(2, "pending")
    text = (a.s.ws / "pricing.py").read_text()
    assert "BASE_RATE = 9.9" in text and "0.8417" in text
    c.post("/api/node", json={"id": 2, "action": "approve"})
    wait(2, "done")
    assert "9.9" in (a.s.ws / "out.txt").read_text()


def test_edits_must_match_once():
    t = "a = 1\nb = 1\n"
    e = lambda kind, find, text: {"kind": kind, "find": find, "text": text}
    assert agent.apply_edits(t, {"edits": [e("replace", "a = 1", "a = 2"), e("add_to_end", "", "c = 3")]}) == "a = 2\nb = 1\n\n\nc = 3\n"
    for bad in (e("replace", "= 1", ""), e("replace", "zz", ""), e("replace", "", "x"), e("add_to_end", "", " ")):
        with pytest.raises(ValueError):
            agent.apply_edits(t, {"edits": [bad]})


def test_excerpt_finds_the_right_page():
    pages = [f"--- page {i} ---\nThe parties agree on terms. " + "filler text " * 60 for i in range(1, 51)]
    pages[36] += "The borrower is [PERSON_1]."
    out = agent.excerpt("\n\n".join(pages), "Who is the borrower in client_contract.pdf?")
    assert "[PERSON_1]" in out and "of 50 parts" in out and len(out) < 5400
    assert agent.excerpt("short", "x") == "short"


def test_remote_models_refused(monkeypatch):
    monkeypatch.setattr(agent, "MODEL", "gemma4:cloud")
    with pytest.raises(RuntimeError):
        asyncio.run(agent.chat([]))


def test_mcp_over_stdio(tmp_path):
    from mcp import ClientSession, StdioServerParameters, stdio_client
    demo.build(tmp_path / "ws", 9, pages=2, needle=1)
    s = core.Session(tmp_path / "state", tmp_path / "ws")
    demo.tag(s)
    s.close()

    async def go():
        p = StdioServerParameters(command=sys.executable, args=["-m", "aegis.mcp_server", str(tmp_path / "ws"), str(tmp_path / "state")], cwd=str(core.ROOT))
        async with stdio_client(p) as (r, w), ClientSession(r, w) as m:
            await m.initialize()
            names = {t.name for t in (await m.list_tools()).tools}

            async def call(n, **k):
                return (await m.call_tool(n, k)).content[0].text
            return names, await call("read_code", path="pricing.py"), await call("write_code", path="pricing.py", content="x"), await call("run_shell", cmd="cat client_strategy.md >/dev/null; curl -sS -m 3 http://example.com")
    names, code, refused, sh = asyncio.run(go())
    assert names == {"read_code", "write_code", "read_pdf", "run_shell"}
    assert "AEGIS_REDACTED_BLOCK_1" in code and "0.8417" not in code
    assert "must stay in place" in refused and "TAINTED" in sh
