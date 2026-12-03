"""Repair UTF-8 text that was decoded as Windows-1252 and re-encoded.

Usage: python tools/fix_encoding.py <path>
"""

import pathlib
import sys

FIXES = {
    "\u00e2\u20ac\u201c": "\u2013",  # en dash
    "\u00e2\u20ac\u201d": "\u2014",  # em dash
    "\u00e2\u20ac\u2122": "\u2019",  # right single quote
    "\u00e2\u20ac\u0153": "\u201c",  # left double quote
    "\u00e2\u20ac\u009d": "\u201d",  # right double quote
    "\u00e2\u20ac\u2026": "\u2026",  # ellipsis
    "\u00e2\u20ac\u00a6": "\u2026",  # ellipsis (byte 0x96 variant)
    "\u00e2\u201d\u20ac": "\u2500",  # box drawing light horizontal
    "\u00c2\u0020": " ",             # no-break space of U+00A0
    "\u00c2\u00a9": "\u00a9",        # copyright sign
    "\u00c2\u00b7": "\u00b7",        # middle dot
    "\u00c2\u00bb": "\u00bb",        # right guillemet
    "\u00c2\u00ab": "\u00ab",        # left guillemet
}

SUFFIXES = {".jsx", ".js", ".html", ".css", ".md", ".json"}


def main() -> int:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    changed = 0
    remaining = 0

    for path in root.rglob("*"):
        if path.suffix not in SUFFIXES or not path.is_file():
            continue
        original = path.read_text(encoding="utf-8")
        text = original
        for bad, good in FIXES.items():
            text = text.replace(bad, good)
        if text != original:
            path.write_text(text, encoding="utf-8")
            changed += 1
            print(f"fixed  {path}")
        for bad in FIXES:
            if bad in text:
                remaining += 1
                print(f"left   {path}: {bad!r}")

    print(f"done: {changed} file(s) repaired, {remaining} unresolved sequence(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
