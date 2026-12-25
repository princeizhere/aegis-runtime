import pytest
from aegis.redact import RedactionError, parses, redact, restore, scrub

PY = '''import os
API_KEY = "zX81kfPq02LmNv7Rt5Yw"

# [AEGIS_START]
WEIGHTS = [0.84, 0.12]
# [AEGIS_END]

class Risk:
    # @aegis_redact_body
    @staticmethod
    def score(income: float) -> float:
        """Returns 0..1."""
        k = income * 0.731
        return k

# @aegis_redact_body
def plain(a):
    return a * 9173

def visible(x):
    # [AEGIS_START]
    x = x * 31337
    # [AEGIS_END]
    return x
'''
JS = '''// @aegis_redact_body
export const f = (a) => { return a * 9173; };
// @aegis_redact_body
function g(a, b) {
  return a + b * 731;
}
class K {
  // @aegis_redact_body
  m(x) { return x * 31337; }
}
'''
C = '''/* @aegis_redact_body */
static int f(int a) {
    return a * 9173;
}
int main(void) { return 0; }
'''
HIDDEN = ["9173", "0.731", "31337", "0.84", "zX81", " 731"]


@pytest.mark.parametrize("name,src", [("a.py", PY), ("a.js", JS), ("a.c", C)])
def test_hides_and_round_trips(name, src):
    view, rs = redact(src, name)
    assert rs and not any(h in view for h in HIDDEN)
    assert restore(view, src, name) == src
    compile(view, name, "exec") if name.endswith("py") else None


def test_signature_and_docstring_stay():
    view, _ = redact(PY, "a.py")
    assert "def score(income: float) -> float:" in view and "Returns 0..1." in view


def test_edit_around_blocks():
    view, _ = redact(PY, "a.py")
    out = restore(view.replace("def visible(x):", "def renamed(x, y=1):") + "\nprint('new')\n", PY, "a.py")
    assert out == PY.replace("def visible(x):", "def renamed(x, y=1):") + "\nprint('new')\n"


def test_attacks_refused():
    view, rs = redact(PY, "a.py")
    t = [r.token for r in rs]
    for bad in (view.replace(rs[1].shown, ""), view + "\n" + rs[1].shown, view.replace(t[1], "@").replace(t[2], t[1]).replace("@", t[2]),
                view + "\n# [AEGIS_START]\n", view.replace(rs[2].shown, f"print({t[2]})"), "print(1)"):
        with pytest.raises(RedactionError):
            restore(bad, PY, "a.py")


def test_unclosed_block_hides_the_rest():
    assert "9173" not in redact("a = 1\n# [AEGIS_START]\nb = 9173\nc = 9173\n", "x.py")[0]


def test_ambiguous_body_marker_withholds():
    with pytest.raises(RedactionError):
        redact("# @aegis_redact_body\nx = 9173\n", "x.py")


def test_secret_scan():
    hide = ['aws = "AKIAIOSFODNN7EXAMPLE"', "GITHUB_TOKEN=ghp_" + "a1B2" * 9, "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "db_password: 'hX82kq0Lm3Zt'"]
    show = ["token = os.environ['TOKEN_1']", "password = get_password(user1)", "tokenizer = 'bert-base-uncased'", "max_tokens = 4096"]
    for s in hide:
        assert "AEGIS_SECRET" in redact(s, "x.env")[0], s
    for s in show:
        assert redact(s, "x.py")[0] == s


def test_syntax_check():
    assert all(parses(s, n) for n, s in (("a.py", PY), ("a.js", JS), ("a.c", C), ("a.md", "((")))
    assert not parses("x = (1 + y = 3 * z)\n", "a.py") and not parses("function (", "a.js")


def test_long_lines_are_fast():
    import time
    t = time.time()
    for unit in ("a", "token", "password=", "eyJ", "secret_"):
        redact(unit * (1_500_000 // len(unit)), "x.txt")
    assert time.time() - t < 8


def test_scrub_catches_old_versions():
    out, n = scrub("diff\n+" + PY.replace("\n", "\n+"), [])
    assert n and not any(h in out for h in HIDDEN)
    view = redact(PY, "a.py")[0]
    assert "def visible" in scrub(view, [])[0]
