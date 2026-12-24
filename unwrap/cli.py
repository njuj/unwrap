"""Command-line entry point. Exit codes: 0 ok · 2 input error."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import traceback
import unicodedata
from pathlib import Path

from . import __version__
from .containers import Container, open_container
from .engine import MAX_INPUT, MAX_LAYERS, Result, unwrap
from .indicators import defang, extract, located_behaviours
from .transforms import as_text

UNICODE = {"sep": "·", "fix": "└", "arrow": "→", "times": "×"}
ASCII = {"sep": "|", "fix": "`-", "arrow": "->", "times": "x"}
MAX_FILE = 4 * MAX_INPUT               # bytes read from a file or stdin (UTF-16 doubles a script, HTML wraps it)
TIMEOUT = 60
# printed as escapes, so input text cannot move the cursor, hide or reverse a line, or rename the terminal: every
# control (Cc, C1 included), format (Cf: bidi, zero-width, tag characters), line or paragraph separator and lone
# surrogate, by Unicode category rather than a list; tab stays (it cannot start a line)
_CANDIDATE = re.compile("[^\t\x20-\x7e]")       # printable ASCII is never unsafe: only the rest is looked up
_UNSAFE = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs", "Cn"))   # Cn: unassigned in this Python's Unicode
# what the behaviours read from a container's structure say: tricks that deceive the user, or plain facts
CONTAINER_STRENGTH = {"T1027": "suspicious", "T1036": "suspicious", "T1027.006": "suspicious"}


def _escape(m: re.Match) -> str:
    c = m.group()
    if unicodedata.category(c) not in _UNSAFE:
        return c
    n = ord(c)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def clean(text: str) -> str:
    return _CANDIDATE.sub(_escape, text)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(clean(message))     # argparse quotes the offending argument (a file name can start with -)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="unwrap",
        description="Peel obfuscation off PowerShell, JavaScript, VBScript and batch statically: Base64, gzip, XOR, "
                    "concatenation, format strings, char codes, reversing, packers. Shortcuts (.lnk) and HTML "
                    "applications (.hta, .html) are opened as containers. Nothing is ever executed.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("file", nargs="?", help="script, shortcut (.lnk) or HTML application to unwrap ('-' for stdin)")
    src.add_argument("-c", "--command", metavar="TEXT", help="unwrap this text instead (e.g. a command line from a log)")
    ap.add_argument("--full", action="store_true", help="print every layer in full, not just a preview")
    ap.add_argument("--layers-dir", type=Path, metavar="DIR", help="write each layer to DIR/layer-NN.txt")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--no-defang", action="store_true", help="print indicators live instead of defanged")
    ap.add_argument("--max-layers", type=int, default=MAX_LAYERS, metavar="N", help=f"default: {MAX_LAYERS}")
    ap.add_argument("--timeout", type=float, default=TIMEOUT, metavar="SECONDS",
                    help=f"stop peeling after this long, 0 for no limit (default: {TIMEOUT})")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def read_input(args) -> tuple[str, str, Container | None]:
    if args.command is not None:
        return args.command, "command line", None
    if args.file == "-":
        raw = sys.stdin.buffer.read(MAX_FILE + 1)
        name = "stdin"
    else:
        with open(args.file, "rb") as f:                 # bounded: a device or a huge file is not read whole
            raw = f.read(MAX_FILE + 1)
        name = Path(args.file).name
    if len(raw) > MAX_FILE:
        raise ValueError(f"input is larger than {MAX_FILE // (1024 * 1024)} MB")
    container = open_container(raw, name)
    if container:
        return container.text, name, container
    return as_text(raw) or raw.decode("utf-8", "replace"), name, None


def _glyphs(stream) -> dict:
    try:
        "".join(UNICODE.values()).encode(getattr(stream, "encoding", None) or "ascii")
        return UNICODE
    except (UnicodeEncodeError, LookupError):
        return ASCII


def _preview(text: str, limit: int) -> list[str]:
    flat = " ".join(text.split())
    return [flat if len(flat) <= limit else flat[:limit - 3] + "..."]


def _rows(text: str) -> list[str]:
    """The lines of a layer, split on CR and LF only: U+2028, U+0085, form feed and the other characters
    str.splitlines() also breaks on are shown escaped, so they cannot pass for a line break."""
    rows = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return rows[:-1] if rows[-1] == "" else rows


def _behaviours(result: Result, container: Container | None) -> list[dict]:
    """Every behaviour with its evidence: where it was read from, the layer and how much it says."""
    out = [{"technique": t, "description": d, "evidence": e, "basis": "container structure",
            "strength": CONTAINER_STRENGTH.get(t, "informational"), "layer": None}
           for t, d, e in (container.findings if container else [])]
    return out + [{"technique": t, "description": d, "evidence": e, "basis": "keyword", "strength": "weak",
                   "layer": i} for t, d, e, i in located_behaviours([layer.text for layer in result.layers])]


def render(result: Result, name: str, elapsed: float, full: bool, live: bool, color: bool, g: dict,
           container: Container | None = None) -> str:
    def paint(text, code):
        return f"\033[{code}m{text}\033[0m" if color else text

    sep = f"  {g['sep']}  "
    lines = [paint(f" unwrap v{__version__}", "1;36") + paint(
        f"{sep}{clean(name)}{sep}{len(result.layers)} layer(s){sep}{result.rewrite_count} rewrite(s)"
        f"{sep}{elapsed:.2f}s",
        "2"), ""]
    if container:
        lines.append(paint(f" CONTAINER  {container.kind}", "1;33"))
        width = max(map(len, container.fields), default=0)
        for k, v in container.fields.items():
            lines.append(f"   {k.ljust(width)}  {clean(v)}")
        lines.append("")
    for layer in result.layers:
        is_final = layer is result.layers[-1]
        title = "FINAL" if is_final and len(result.layers) > 1 else f"LAYER {layer.index}"
        meta = f"{layer.language}{sep}{len(layer.text):,} chars"
        if layer.rewrites:
            meta += f"{sep}rewrites: " + ", ".join(f"{k} {g['times']}{v}" for k, v in layer.rewrites.items())
        lines.append(paint(f" {title}", "1;35" if is_final else "1") + "  " + paint(meta, "2"))
        body = _rows(layer.text) if (full or is_final) else _preview(layer.text, 160)
        for row in body[:400]:
            lines.append("   " + clean(row))
        if layer.decoded_by:
            d = layer.decoded_by
            lines.append("   " + paint(f"{g['fix']} decoded: {d.technique}{sep}{d.detail}", "32"))
        lines.append("")
    if result.artifacts:
        lines.append(paint(" BINARY PAYLOADS", "1"))
        for a in result.artifacts:
            lines.append(f"   {a.kind:<16} {a.size:>10,} bytes  sha256 {a.sha256}  (layer {a.layer}, {a.technique})")
        lines.append("")
    texts = [layer.text for layer in result.layers]
    iocs = extract(texts)
    if iocs:
        lines.append(paint(" INDICATORS", "1"))
        for kind, values in iocs.items():
            for v in values[:25]:
                lines.append(f"   {kind:<9} " + clean(v if live else defang(v, kind)))
        lines.append("")
    found = _behaviours(result, container)
    if found:
        lines.append(paint(" BEHAVIOUR", "1"))
        width = max(len(b["technique"]) for b in found)
        for b in found:
            lines.append(f"   {paint(b['technique'].ljust(width), '35')}  {b['description']}  " +
                         paint(f"{g['arrow']} {clean(b['evidence'][:90])}", "2"))
        if any(b["basis"] == "keyword" for b in found):
            lines.append(paint("   keyword matches are weak evidence: legitimate scripts use the same commands", "2"))
        lines.append("")
    for limit in result.limits:
        lines.append(paint(f" limit: {clean(limit)}", "1;33"))
    if result.limits:
        lines.append(paint(" the analysis above is incomplete", "1;33"))
    lines.append(paint(f" stopped: {result.stopped}", "2"))
    return "\n".join(lines)


def to_json(result: Result, name: str, live: bool, container: Container | None = None) -> dict:
    texts = [layer.text for layer in result.layers]
    iocs = extract(texts)
    return {
        "version": __version__, "schema_version": 2, "input": name, "stopped": result.stopped,
        "complete": result.complete, "limits_hit": result.limits, "final": result.final,
        "layers": [{"index": layer.index, "language": layer.language, "text": layer.text, "rewrites": layer.rewrites,
                    "decoded_by": None if not layer.decoded_by else {"technique": layer.decoded_by.technique,
                                                                      "detail": layer.decoded_by.detail}}
                   for layer in result.layers],
        "artifacts": [vars(a) for a in result.artifacts],
        "indicators": {k: [v if live else defang(v, k) for v in vals] for k, vals in iocs.items()},
        "container": None if not container else {"kind": container.kind, "fields": container.fields},
        "behaviours": _behaviours(result, container),
    }


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception:  # noqa: BLE001 - a bug: Python's traceback, escaped (it can quote the input); 2, the error code
        for line in traceback.format_exc().rstrip("\n").split("\n"):   # not splitlines(): it also splits on \x1c, \x85, \u2028
            print(clean(line), file=sys.stderr)
        return 2


def _main(argv: list[str] | None) -> int:
    args = build_parser().parse_args(argv)
    try:
        text, name, container = read_input(args)
        started = time.perf_counter()
        result = unwrap(text, max_layers=max(1, args.max_layers), language=container and container.language,
                        timeout=max(0.0, args.timeout))
        elapsed = time.perf_counter() - started
    except (OSError, ValueError) as e:
        print(f"unwrap: {clean(str(e))}", file=sys.stderr)          # an OSError names the file
        return 2
    if args.layers_dir:
        args.layers_dir.mkdir(parents=True, exist_ok=True)
        for layer in result.layers:
            # fixed .txt names: a peeled payload never lands as something that runs; a lone surrogate is kept as \\ud800
            (args.layers_dir / f"layer-{layer.index:02d}.txt").write_text(layer.text, encoding="utf-8",
                                                                          errors="backslashreplace")
    if args.json:
        print(json.dumps(to_json(result, name, args.no_defang, container), indent=2))   # ASCII: valid JSON in any console encoding
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        color = not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()
        print(render(result, name, elapsed, args.full, args.no_defang, color, _glyphs(sys.stdout), container))
    return 0
