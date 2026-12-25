"""The same four tools over MCP (stdio), for Claude Code and other MCP clients.

Access to real protected code, label changes and rollback are left out on purpose: those are
the user's decisions and are only available in the app.
"""
import sys
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import core

mcp = MCPServer("aegis")
S: core.Session = None


def _safe(fn, *a):
    try:
        return fn(*a)
    except core.Denied as e:
        raise ToolError(str(e))


@mcp.tool()
def read_code(path: str) -> str:
    """Read a source file. Protected blocks appear as [AEGIS_...] placeholders."""
    return _safe(S.read_code, path)["text"]


@mcp.tool()
def write_code(path: str, content: str) -> str:
    """Write a whole file. Keep every [AEGIS_...] placeholder line exactly as shown, in order."""
    r = _safe(S.write_code, path, content)
    return f"wrote {r['path']}, restored {r['restored_blocks']} protected block(s)"


@mcp.tool()
def read_pdf(path: str) -> str:
    """Read a PDF. Personal data in protected documents appears as tokens such as [PERSON_1]."""
    return _safe(S.read_pdf, path)["text"]


@mcp.tool()
def run_shell(cmd: str) -> str:
    """Run a bash command in the sandbox. Network stops for the session once confidential data is read."""
    r = _safe(S.run_shell, cmd)
    notes = [f"network blocked: {b}" for b in r["blocked"][:3]] + [f"denied: {d}" for d in r["denied"][:3]]
    return f"exit {r['exit']}\n{r['output']}" + ("\n[aegis] " + "; ".join(notes) if notes else "")


def main():
    global S
    if len(sys.argv) < 2:
        raise SystemExit("usage: python -m aegis.mcp_server WORKSPACE [STATE_DIR]")
    S = core.Session(Path(sys.argv[2]) if len(sys.argv) > 2 else Path.home() / ".aegis", Path(sys.argv[1]))
    try:
        mcp.run()
    finally:
        S.close()


if __name__ == "__main__":
    main()
