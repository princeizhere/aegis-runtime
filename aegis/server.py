"""Local web app. Binds to 127.0.0.1 and needs the token printed at startup, so other
websites open in the same browser cannot drive it."""
import argparse
import asyncio
import contextlib
import hmac
import secrets
import shutil
import tempfile
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse

from . import agent, core, demo, gauntlet

WEB = core.ROOT / "web"
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"


def clean(x):
    """File names can hold bytes that are not valid text; they must not break the page."""
    if isinstance(x, str):
        return x.encode("utf-8", "replace").decode()
    if isinstance(x, dict):
        return {clean(k): clean(v) for k, v in x.items()}
    return [clean(v) for v in x] if isinstance(x, (list, tuple)) else x


class App:
    def __init__(self, home: Path, ws: Path, port: int):
        self.home, self.port, self.token = home, port, secrets.token_urlsafe(24)
        self.socks, self.loop, self.gauntlet = set(), None, {"busy": False, "rows": [], "summary": None}
        self.sink = None
        self.open(ws)

    def send(self, msg):
        """Safe from any thread."""
        if self.loop:
            self.loop.call_soon_threadsafe(self._push, msg)

    def _push(self, msg):
        for q in self.socks:
            q.put_nowait(clean(msg))

    def open(self, ws: Path):
        new = core.Session(self.home, ws, lambda e: self.send({"type": "EVENT", "event": e}), [self.sink.port] if self.sink else [])
        if getattr(self, "s", None):
            self.s.close()
        self.s, self.runner = new, agent.Runner(new, self.send)

    def state(self):
        return {"session": self.s.state(), "tree": self.s.tree(), "plan": self.runner.snapshot(), "model": agent.MODEL,
                "events": self.s.audit.tail(150), "gauntlet": self.gauntlet, "leaked": bool(self.sink and self.sink.leaked(demo.CANARY))}


def create(home: Path, ws: Path, port=8000) -> FastAPI:
    a = App(home, ws, port)

    @contextlib.asynccontextmanager
    async def life(_):
        a.loop = asyncio.get_running_loop()
        yield
        await a.runner.stop()
        a.s.close()

    app = FastAPI(lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.a = a
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}", "testserver"}

    @app.middleware("http")
    async def guard(req: Request, call_next):
        if req.headers.get("host") not in hosts:
            return JSONResponse({"error": "bad host"}, 403)
        if req.url.path.startswith("/api/") and not hmac.compare_digest(req.headers.get("x-aegis-token", "").encode(), a.token.encode()):
            return JSONResponse({"error": "open the link printed in the terminal"}, 401)
        try:
            r = await call_next(req)
        except (core.Denied, ValueError, KeyError, OSError, RuntimeError) as e:
            return JSONResponse({"error": str(e)}, 400)
        r.headers.update({"Content-Security-Policy": CSP, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})
        return r

    for name in ("index.html", "app.js", "style.css"):
        app.get("/" if name == "index.html" else f"/{name}")(lambda n=name: FileResponse(WEB / n))

    @app.websocket("/events")
    async def events(ws: WebSocket):
        if ws.headers.get("host") not in hosts or not hmac.compare_digest(ws.query_params.get("token", "").encode(), a.token.encode()):
            await ws.close(4401)
            return
        await ws.accept()
        q = asyncio.Queue()
        a.socks.add(q)

        async def pump():
            while True:
                await ws.send_json(await q.get())
        t = asyncio.create_task(pump())
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            t.cancel()
            a.socks.discard(q)

    T = asyncio.to_thread

    @app.get("/api/state")
    async def state():
        return {**clean(await T(a.state)), "ready": await agent.model_ready()}

    @app.get("/api/file")
    async def file(path: str):
        """What the model would see. Viewing here does not taint the session: only the user is reading."""
        p = a.s.path(path)
        if p.suffix.lower() == ".pdf":
            return {"text": "PDF: ask the agent to read it, or label it MASK_PDF first."}
        return {"text": a.s.view(p)[0].encode("utf-8", "replace").decode() or "(binary or large file)"}

    @app.post("/api/{action}")
    async def act(action: str, req: Request):
        b = await req.json()
        s, run = a.s, a.runner
        if action == "label":
            await T(s.label, b["path"], b.get("level"))
        elif action == "untrusted":
            await T(s.policy.set_untrusted, (s.ws / b["path"]).resolve(), bool(b["on"]))
        elif action == "release":
            await T(s.release, b["path"])
        elif action == "chat":
            run.start(str(b["goal"])[:4000])
        elif action == "demo":
            if not a.sink:
                raise core.Denied("start with --demo to use the scripted attack")
            run.start(*agent.scripted_hijack(a.sink.port))
        elif action == "node":
            if b["action"] not in ("approve", "reject", "prune", "live", "reveal"):
                raise ValueError("unknown action")
            run.answer(int(b["id"]), b["action"])
        elif action == "auto":
            run.auto = bool(b["on"])
        elif action == "stop":
            await run.stop()
        elif action == "rollback":
            if run.busy():
                raise core.Denied("stop the plan before rolling back")
            r = await T(s.rollback, b["to"])
            return clean({"undo": r["undo"], "changes": r["changes"], "tree": await T(s.tree)})
        elif action == "unmask":
            return {"text": s.vault.reveal(str(b["text"]))}
        elif action in ("open", "new_session"):
            if run.busy():
                raise core.Denied("stop the plan first")
            await T(a.open, Path(b["path"]).expanduser() if action == "open" else s.ws)
        elif action == "verify":
            return await T(s.audit.verify)
        elif action == "gauntlet":
            if a.gauntlet["busy"]:
                raise core.Denied("already running")
            a.gauntlet = {"busy": True, "rows": [], "summary": None}

            def row(r):
                a.gauntlet["rows"].append(r)
                a.send({"type": "GAUNTLET", "row": r})

            async def go():
                try:
                    a.gauntlet["summary"] = gauntlet.summary(await T(gauntlet.run, row))
                finally:
                    a.gauntlet["busy"] = False
                    a.send({"type": "GAUNTLET_DONE", "summary": a.gauntlet["summary"]})
            a.gauntlet_task = asyncio.create_task(go())
        else:
            return JSONResponse({"error": "unknown action"}, 404)
        return clean({"ok": True, "tree": await T(a.s.tree), "session": a.s.state()})

    return app


def main():
    ap = argparse.ArgumentParser(prog="aegis")
    ap.add_argument("workspace", nargs="?", help="project folder to open")
    ap.add_argument("--demo", action="store_true", help="use a throwaway synthetic workspace with a local attack listener")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--home", type=Path, default=Path.home() / ".aegis")
    o = ap.parse_args()
    if not core.RUNNER.exists():
        raise SystemExit("build the sandbox first: make -C sandbox")
    if not o.demo and not o.workspace:
        ap.error("give a project folder, or --demo")
    tmp = None
    if o.demo:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-demo-"))
        sink = gauntlet.Listener(tmp)
        ws, o.home = tmp / "loan-desk", tmp / "state"
        demo.build(ws, sink.port)
    app = create(o.home, Path(o.workspace) if not o.demo else ws, o.port)
    a = app.state.a
    if o.demo:
        a.sink, a.s.ports = sink, (sink.port,)
        demo.tag(a.s)
    print(f"\n  AegisRuntime: http://127.0.0.1:{o.port}/#{a.token}\n", flush=True)
    try:
        uvicorn.run(app, host="127.0.0.1", port=o.port, log_level="warning")
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
