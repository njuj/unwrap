"""Terminal output escapes by Unicode category, not by a list (TT-3).

Synthetic inputs only: strings built in memory and empty or one-line temporary files with hostile names. Nothing is
run or fetched. Each test fails before this change, which escaped a fixed list of characters: tag characters
(U+E0000-E007F) and other format characters outside the list reached the terminal raw."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from unwrap import cli  # noqa: E402
from unwrap.cli import ASCII, clean, render, to_json  # noqa: E402
from unwrap.engine import unwrap  # noqa: E402
from lnkwriter import make_lnk  # noqa: E402

UNSAFE = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
LONE = b"\xff".decode("utf-8", "surrogateescape")        # what a non-UTF-8 byte becomes under surrogateescape
# (raw, as printed)
HOSTILE = [
    ("\x1b[31mred", r"\x1b[31mred"),                     # CSI colour
    ("\x1b[10;5Hmoved", r"\x1b[10;5Hmoved"),             # CSI cursor move
    ("\x1b[2J\x1b[H", r"\x1b[2J\x1b[H"),                 # clear screen, cursor home
    ("\x1b]0;owned\x07", r"\x1b]0;owned\x07"),           # OSC 0 title, BEL terminator
    ("\x1b]52;c;ZXZpbA==\x1b\\", r"\x1b]52;c;ZXZpbA==\x1b" "\\"),   # OSC 52 clipboard, ST terminator
    ("\x9b2J", r"\x9b2J"),                               # C1 CSI
    ("ok\rFAKE", r"ok\x0dFAKE"),                         # carriage return overwrites the line
    ("abc\x08\x08\x08xyz", r"abc\x08\x08\x08xyz"),       # backspace
    ("\u202etxt.exe", r"\u202etxt.exe"),                 # right-to-left override
    ("\u2066\u2067\u2068\u2069", r"\u2066\u2067\u2068\u2069"),   # bidi isolates
    ("a\u2028b\u2029c", r"a\u2028b\u2029c"),             # line and paragraph separators
    ("a\u200bb\ufeffc", r"a\u200bb\ufeffc"),             # zero-width space, BOM
    ("x\U000e0041\U000e007f", r"x\U000e0041\U000e007f"),  # tag characters: invisible text
    ("a\U0001d173b", r"a\U0001d173b"),                   # musical format character
    ("lone" + LONE, r"lone\udcff"),                      # lone surrogate
    ("a\u2065b", r"a\u2065b"),                           # unassigned, inside the bidi block
    ("a\u0378\U00050000b", r"a\u0378\U00050000b"),        # unassigned in Unicode 15.0, 16.0 and 17.0
]
ORDINARY = ["plain ascii ~!@#$%^&*()", "\u0645\u0642\u0647\u0649 \u4e2d\u6587 caf\u00e9 e\u0301", "tab\tkept",
            "\U0001f600 emoji", "\u00a0nbsp and \u3000ideographic space"]


def raw_unsafe(text: str, allowed: str = "\n\t") -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in UNSAFE and c not in allowed})


class Escaper(unittest.TestCase):
    def test_every_control_format_and_separator_character_is_escaped(self):
        bad = [f"U+{n:04X}" for n in range(0x110000) if n != 0x09
               and unicodedata.category(chr(n)) in UNSAFE and raw_unsafe(clean(chr(n)))]
        self.assertEqual(bad, [])

    def test_hostile_sequences_print_as_escapes_and_ordinary_text_is_unchanged(self):
        for raw, shown in HOSTILE:
            with self.subTest(shown=shown):
                self.assertEqual(clean(f"<{raw}>"), f"<{shown}>")
        for text in ORDINARY + ["private use \ue000\U000f0000"]:
            self.assertEqual(clean(text), text)


class Report(unittest.TestCase):
    def test_text_report_shows_escapes_and_json_keeps_the_values(self):
        script = "\n".join(f"Write-Host '{raw}'" for raw, _ in HOSTILE)
        name = "evil" + "".join(raw for raw, _ in HOSTILE) + ".ps1"
        r = unwrap(script)
        out = render(r, name, 0.0, True, False, False, ASCII)
        self.assertEqual(raw_unsafe(out), [])
        self.assertIn("evil" + "".join(shown for _, shown in HOSTILE) + ".ps1", out)
        self.assertIn(r"Write-Host 'a\u2028b\u2029c'", out)       # a Unicode line break is not a row of the script
        data = json.loads(json.dumps(to_json(r, name, False)))
        self.assertEqual(data["input"], name)                  # JSON carries the value itself, escaped by json
        self.assertEqual(data["layers"][0]["text"], script)

    def test_shortcut_fields_cannot_hide_text(self):
        lnk = make_lnk(r"C:\Windows\System32\cmd.exe", "/c echo", workdir="C:\\x\U000e0041\u2066y",
                       icon="i\u200b\U000e0020")
        out = run(["-"], stdin=lnk)[0]
        self.assertEqual(raw_unsafe(out), [])
        self.assertIn(r"C:\x\U000e0041\u2066", out)


NAMES = ["bidi\u202eabc.ps1", "tag\U000e0041\U000e0042.ps1", "zw\u200b\ufeff.ps1", "line\u2028sep.ps1",
         "isolate\u2066x\u2069.ps1", "c1\x9b2J.ps1", "nel\x85.ps1", "lone\udc80.ps1", "esc\x1b[2J.ps1",
         "cr\rx.ps1"]


def run(argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    if stdin is not None:
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin))
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--no-color", *argv])
    finally:
        sys.stdin = old_stdin
    return out.getvalue(), err.getvalue(), code


class HostileFileNames(unittest.TestCase):
    """Files whose names this OS accepts (Windows: bidi, tag, zero-width, U+2028, C1 and lone surrogates). The
    right-to-left override does not spell a fake extension: Defender blocks reading such a file (EINVAL)."""

    def test_printed_name_is_escaped(self):
        tried = 0
        with tempfile.TemporaryDirectory() as d:
            for name in NAMES:
                path = os.path.join(d, name)
                try:
                    with open(path, "w", encoding="utf-8") as f:
                        f.write("Write-Host 'hello'\n")
                except (OSError, UnicodeError):
                    continue                     # this file system does not accept the name
                tried += 1
                with self.subTest(name=ascii(name)):
                    out, err, code = run([path])
                    self.assertEqual(code, 0, err)
                    self.assertEqual(raw_unsafe(out + err), [])
                    self.assertIn(clean(name), out)
        self.assertGreaterEqual(tried, 6)


class UnexpectedError(unittest.TestCase):
    def test_the_traceback_of_an_unexpected_error_is_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.ps1"
            p.write_text("x", encoding="utf-8")
            err = io.StringIO()
            with mock.patch("unwrap.cli.unwrap", side_effect=RuntimeError("boom " + bad)), contextlib.redirect_stderr(err):
                code = cli.main([str(p)])
        self.assertEqual(code, 2)                    # the documented error code, not an undocumented 1
        self.assertTrue(err.getvalue().startswith("Traceback (most recent call last):"))
        self.assertIn("\nRuntimeError: boom " + shown + "\n", err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


class UsageError(unittest.TestCase):
    def test_the_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error; a file name can start with - (tool * in a folder)
        import contextlib, io
        from unwrap.cli import build_parser
        bad = "--x" + "".join(raw for raw, _ in HOSTILE)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            build_parser().parse_args(["x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: ", err.getvalue())
        self.assertIn("--x" + "".join(s for _, s in HOSTILE), err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
