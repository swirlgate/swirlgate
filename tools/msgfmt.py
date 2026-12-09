#!/usr/bin/python3
r"""Compile a gettext .po catalog to the binary .mo format — stdlib only.

    tools/msgfmt.py <in.po> <out.mo>

A small stand-in for Babel/msgfmt.py: swirlgate's catalogs are plain msgid/msgstr pairs with a
header, so this reads exactly that (msgid/msgstr/msgid_plural/msgstr[n], `#` comments, `msgctxt`
refused) and writes the GNU .mo the `gettext` module reads back. packaging/build-deb.sh runs it
into the package next to the .po; the tests run it into a temp dir. The .mo is never committed.

Escape handling follows GNU gettext: the C escapes in a quoted string (\n \t \\ \" and \xHH,
\NNN-octal, \uXXXX, \UXXXXXXXX) turn into characters; a msgstr that is a msgid-fuzzy copy is not
special-cased because this tool never reads fuzzy flags — an entry with a fuzzy flag keeps its
msgstr, which is what a build wants (the reviewer fixes the flag, not the build).
"""
import ast
import struct
import sys


class PoError(Exception):
    pass


def _unescape(token: str) -> str:
    r"""One whole double-quoted .po string (quotes and all) to its value.

    A .po string is already a Python string literal: ast handles the C escapes gettext uses
    (\n \t \\ \NNN-octal) and \xHH, \uXXXX, \UXXXXXXXX are Python's too. The only gettext escape
    Python lacks is the line-continuation backslash-newline, which cannot appear inside one
    quoted line anyway.
    """
    try:
        return ast.literal_eval(token)
    except (SyntaxError, ValueError) as e:
        raise PoError(f"bad string: {token!r} ({e})")


def parse_po(text: str) -> dict[str, str | tuple[str, str]]:
    """The catalog as msgid -> msgstr, or msgid -> (plural form, its translation) for a plural entry.

    The header entry (msgid "") is included, exactly as it is in the file. A bare quoted line
    continues the string of the keyword above it, which is how a long sentence is wrapped.
    """
    entries: dict[str, str | tuple[str, str]] = {}
    msgid: list[str] | None = None
    msgid_plural: list[str] | None = None
    msgstr: dict[int, list[str]] = {}
    order: list[int] = []                       # msgstr indexes as they appear, for the plural form
    target: list[str] | None = None             # the list a continuation line appends to

    def flush():
        nonlocal msgid, msgid_plural, msgstr, order, target
        if msgid is not None:
            key = "".join(msgid)
            if msgid_plural is not None:
                parts = ["".join(msgstr[i]) for i in order]
                if len(parts) != 1:
                    raise PoError(f"this tool keeps one plural form; {key!r} has {len(parts)}")
                entries[key] = ("".join(msgid_plural), parts[0])   # (plural form, its translation)
            else:
                if 0 not in msgstr:
                    raise PoError(f"{key!r} has no msgstr line")
                entries[key] = "".join(msgstr[0])
        msgid, msgid_plural, msgstr, order, target = None, None, {}, [], None

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if line.startswith('"'):                           # continuation of the last keyword
                if target is None:
                    raise PoError(f"line {lineno}: string outside an entry")
                target.append(_unescape(line))
                continue
            keyword, _, rest = line.partition(" ")
            if keyword == "msgid":
                if msgid is not None:
                    if not msgstr:
                        raise PoError(f"line {lineno}: msgid inside an unfinished entry")
                    flush()                                   # the entry above is complete
                msgid = [_unescape(rest)]
                target = msgid
            elif keyword == "msgid_plural":
                if msgid is None:
                    raise PoError(f"line {lineno}: msgid_plural before msgid")
                msgid_plural = [_unescape(rest)]
                target = msgid_plural
            elif keyword == "msgstr" or keyword.startswith("msgstr["):
                if msgid is None:
                    raise PoError(f"line {lineno}: msgstr before msgid")
                index = 0
                if keyword != "msgstr":                      # msgstr[1] "..."
                    index = int(keyword[len("msgstr["):-1])
                elif rest.startswith("["):                  # msgstr [1] "..." / msgstr[1] "..."
                    close = rest.index("]")
                    index = int(rest[1:close])
                    rest = rest[close + 1:].strip()
                if index in msgstr:
                    raise PoError(f"line {lineno}: two msgstr[{index}] for one msgid")
                if index not in order:
                    order.append(index)
                msgstr[index] = [_unescape(rest)]
                target = msgstr[index]
            elif keyword in ("msgctxt", "flags"):
                raise PoError(f"line {lineno}: {keyword} is not supported")
            else:
                raise PoError(f"line {lineno}: unknown keyword {keyword!r}")
        except PoError:
            raise
        except Exception as e:
            raise PoError(f"line {lineno}: {e}")
    flush()
    header = entries.get("", "")
    if "content-type:" not in header.lower() or "charset=" not in header.lower():
        raise PoError('the catalog has no header entry (msgid "") naming a Content-Type and charset')
    return entries


def compile_mo(entries: dict[str, str | tuple[str, str]]) -> bytes:
    """The .mo bytes GNU gettext reads: catalogue, hash table left empty (gettext scans linearly).

    The layout is the GNU one: a 7-word header (magic, revision 0, count, offset of the original
    table, offset of the translation table, hash size 0, hash offset 0), then two tables of
    (length, offset) pairs, then the two NUL-terminated string pools.
    """
    catalog: list[tuple[str, str]] = []
    for msgid, msgstr in entries.items():
        if isinstance(msgstr, tuple):              # gettext keys a plural entry "singular\x00plural"
            catalog.append((msgid + "\x00" + msgstr[0], msgstr[1]))
        else:
            catalog.append((msgid, msgstr))
    catalog.sort(key=lambda pair: pair[0])         # gettext binary-searches this order
    n = len(catalog)
    o_off = 28                                     # right after the 7-word header
    s_off = o_off + 8 * n                          # one (length, offset) pair per entry per table
    ids_off = s_off + 8 * n
    strs_off = ids_off + sum(len(m.encode("utf-8")) + 1 for m, _ in catalog)

    def pool(strings, base: int) -> tuple[bytes, list[tuple[int, int]]]:
        """The NUL-terminated pool for one column, and its (length, offset) table.

        The NUL separates the strings in the pool; the length in the table leaves it out.
        """
        data = bytearray()
        table = []
        for text in strings:
            b = text.encode("utf-8")
            table.append((len(b), base + len(data)))
            data += b + b"\x00"
        return bytes(data), table

    ids, o_table = pool([m for m, _ in catalog], ids_off)
    strs, s_table = pool([s for _, s in catalog], strs_off)
    head = struct.pack("<7I", 0x950412de, 0, n, o_off, s_off, 0, 0)
    tables = struct.pack(f"<{4 * n}I", *(x for pair in o_table for x in pair),
                         *(x for pair in s_table for x in pair))
    return head + tables + ids + strs


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        entries = parse_po(open(argv[1], encoding="utf-8").read())
        out = compile_mo(entries)
    except PoError as e:
        print(f"msgfmt: {argv[1]}: {e}", file=sys.stderr)
        return 1
    with open(argv[2], "wb") as f:
        f.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
