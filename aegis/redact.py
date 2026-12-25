"""Hide protected code from the model and put it back, byte for byte, on write.

Three things get hidden:
  * marker blocks:  [AEGIS_START] ... [AEGIS_END]
  * function bodies under a `@aegis_redact_body` comment (signature and docstring stay visible)
  * likely credentials that nobody marked (known key formats, or high-entropy values
    assigned to secret-looking names)
"""
import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

START, END = "[AEGIS_START]", "[AEGIS_END]"
TOKEN = re.compile(r"\[AEGIS_(?:REDACTED_BLOCK|SECRET)_\d+\]")
HASH_COMMENT = {".py", ".sh", ".rb", ".yml", ".yaml", ".toml", ".env", ".cfg", ".ini", ".conf", ".txt", ".md", ""}
MAX_SCAN = 2_000_000

SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
]
ASSIGNED = re.compile(
    # starts at the keyword and is bounded, so a huge line cannot make it slow
    r"(?i)(?:secret|token|passw(?:or)?d|api[_-]?key|private[_-]?key|credential)[\w.-]{0,60}['\"]?\s*[:=]\s*['\"]?(?P<v>[^\s'\",;#]{12,})")


class RedactionError(ValueError):
    pass


@dataclass
class Region:
    start: int
    end: int
    kind: str  # "block", "body" or "secret"
    token: str = ""
    shown: str = ""


def entropy(s: str) -> float:
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values())


def _marker_regions(text):
    out, pos = [], 0
    while (s := text.find(START, pos)) >= 0:
        line = text.rfind("\n", 0, s) + 1
        e = text.find(END, s)
        nl = text.find("\n", e) if e >= 0 else -1
        # an unclosed block hides everything to the end of the file
        stop = len(text) if e < 0 or nl < 0 else nl
        out.append(Region(line, stop, "block"))
        pos = stop
    return out


@lru_cache
def _parser(ext):
    import tree_sitter as ts
    if ext == ".py":
        import tree_sitter_python as g
    elif ext in (".js", ".mjs", ".cjs", ".jsx"):
        import tree_sitter_javascript as g
    elif ext in (".c", ".h"):
        import tree_sitter_c as g
    else:
        return None
    return ts.Parser(ts.Language(g.language()))


def parses(text: str, path: str) -> bool:
    """False only if we know the language and the text has a syntax error."""
    p = _parser(Path(path).suffix.lower())
    return p is None or not p.parse(text.encode("utf-8", "surrogateescape")).root_node.has_error


def _body_regions(text, ext):
    if "@aegis_redact_body" not in text:
        return []
    parser = _parser(ext)
    if parser is None:
        raise RedactionError(f"@aegis_redact_body is not supported for {ext or 'this file type'}; use {START} markers")
    data = text.encode("utf-8", "surrogateescape")
    out, wanted = [], 0

    def char(b):
        return len(data[:b].decode("utf-8", "surrogateescape"))

    def body_of(node):
        if (b := node.child_by_field_name("body")) is not None and "function" in node.type or node.type == "method_definition":
            return node.child_by_field_name("body")
        for c in node.children:  # decorated functions, exports, `const f = () => {}`
            if c.type not in ("block", "statement_block", "compound_statement", "class_body") and (b := body_of(c)):
                return b
        return None

    def walk(node):
        nonlocal wanted
        kids = node.children
        for i, k in enumerate(kids):
            if k.type == "comment" and b"@aegis_redact_body" in k.text:
                wanted += 1
                nxt = next((n for n in kids[i + 1:] if n.type != "comment"), None)
                # tree-sitter can attach a leading comment to the block's parent
                if nxt is not None and nxt.type in ("block", "class_body") and nxt.children:
                    nxt = next((n for n in nxt.children if n.type != "comment"), None)
                b = body_of(nxt) if nxt is not None else None
                if b is None:
                    continue
                if ext == ".py":
                    first = b.children[0]
                    s, e = b.start_byte, b.end_byte
                    if first.type == "expression_statement" and first.children[0].type == "string" and len(b.children) > 1:
                        s = first.end_byte
                        s += len(data[s:e]) - len(data[s:e].lstrip())
                    elif first.type == "string" and len(b.children) > 1:
                        s = first.end_byte
                        s += len(data[s:e]) - len(data[s:e].lstrip())
                else:
                    s, e = b.start_byte + 1, b.end_byte - 1  # keep the braces
                out.append(Region(char(s), char(e), "body"))
            walk(k)

    walk(parser.parse(data).root_node)
    if len(out) != wanted or text.count("@aegis_redact_body") != wanted:
        raise RedactionError("an @aegis_redact_body comment could not be matched to a function; refusing to show the file")
    return out


def _secret_regions(text):
    out = [Region(m.start(), m.end(), "secret") for p in SECRETS for m in p.finditer(text)]
    for m in ASSIGNED.finditer(text):
        v = m["v"]
        if entropy(v) >= 3.3 and re.search(r"\d", v) and not re.search(r"[(){}<>\[\]]|^\$|^os\.|^process\.", v):
            out.append(Region(m.start("v"), m.end("v"), "secret"))
    return out


def regions(text: str, path: str = "") -> list[Region]:
    ext = Path(path).suffix.lower()
    found = _marker_regions(text) + _body_regions(text, ext)
    found += _secret_regions(text)
    found.sort(key=lambda r: (r.start, -r.end))
    kept = []
    for r in found:
        if kept and r.start < kept[-1].end:  # overlaps: extend, never expose the tail
            kept[-1].end = max(kept[-1].end, r.end)
        else:
            kept.append(r)
    blocks = secrets = 0
    for r in kept:
        if r.kind == "secret":
            secrets += 1
            r.token = r.shown = f"[AEGIS_SECRET_{secrets}]"
            continue
        blocks += 1
        r.token = f"[AEGIS_REDACTED_BLOCK_{blocks}]"
        hidden = text[r.start:r.end]
        if r.kind == "body":
            r.shown = f"pass  # {r.token}" if ext == ".py" else f" /* {r.token} */ "
        else:
            pad = hidden[:len(hidden) - len(hidden.lstrip())]
            r.shown = pad + (f"# {r.token}" if ext in HASH_COMMENT else f"/* {r.token} */")
    return kept


def redact(text: str, path: str = "") -> tuple[str, list[Region]]:
    rs, out, pos = regions(text, path), [], 0
    for r in rs:
        out += [text[pos:r.start], r.shown]
        pos = r.end
    return "".join(out) + text[pos:], rs


def restore(new: str, original: str, path: str = "") -> str:
    """Merge the model's edit with the hidden parts of the file on disk, or refuse."""
    rs = regions(original, path)
    if START in new or END in new or "@aegis_redact_body" in new.replace("@aegis_redact_body", "", original.count("@aegis_redact_body")):
        raise RedactionError("the new content adds protection markers; only the user can place them")
    want, got = [r.token for r in rs], TOKEN.findall(new)
    if got != want:
        gone = [t for t in want if t not in got]
        raise RedactionError(f"protected blocks must stay in place, once each and in order. Missing: {', '.join(gone) or 'none'}; found: {', '.join(got) or 'none'}")
    out, pos = [], 0
    for r in rs:
        i = new.find(r.shown.strip() if r.kind != "secret" else r.shown, pos)
        if i < 0:
            raise RedactionError(f"the line holding {r.token} was changed; keep it exactly as shown")
        if r.kind == "block":  # the hidden text carries its own indentation
            i = new.rfind("\n", 0, i) + 1 if not new[new.rfind("\n", 0, i) + 1:i].strip() else i
        out += [new[pos:i], original[r.start:r.end]]
        pos = new.find(r.token, i) + len(r.token)
        if r.kind != "secret" and "/*" in r.shown:
            pos = new.find("*/", pos) + 2
            if r.kind == "body" and new[pos:pos + 1] == " ":
                pos += 1
            if r.kind == "body" and out[-2].endswith(" "):
                out[-2] = out[-2][:-1]
    return "".join(out) + new[pos:]


def needs_withholding(data: bytes) -> bool:
    """For files too large to redact: does anything in them need protection?"""
    if START.encode() in data or b"@aegis_redact_body" in data:
        return True
    return bool(_secret_regions(data.decode("utf-8", "surrogateescape")))


def scrub(output: str, hidden: list[str]) -> tuple[str, int]:
    """Second line of defence for command output: remove hidden lines printed as-is, and anything
    still carrying protection markers, such as an old version of a file printed by Git."""
    n = 0
    for r in reversed(_marker_regions(output)):
        output, n = output[:r.start] + "[AEGIS_SCRUBBED]" + output[r.end:], n + 1
    for m in reversed(list(re.finditer("@aegis_redact_body", output))):
        after = output[m.end():].split("\n", 40)
        if not any("[AEGIS_REDACTED_BLOCK" in l for l in after[:40]):
            output, n = output[:m.end()] + "\n[AEGIS_SCRUBBED: rest of the output withheld]", n + 1
    found = sorted(_secret_regions(output), key=lambda r: r.start)
    for r in reversed(found):
        output, n = output[:r.start] + "[AEGIS_SCRUBBED]" + output[r.end:], n + 1
    lines = {l.strip() for h in hidden for l in h.splitlines() if len(l.strip()) >= 8 and START not in l and END not in l}
    for l in sorted(lines, key=len, reverse=True):
        n += output.count(l)
        output = output.replace(l, "[AEGIS_SCRUBBED]")
    return output, n
