#!/usr/bin/env python3
"""Name the Rust files whose changes are comments alone.

    comments-only.py <base> <head>     each file in the one and in the other
    comments-only.py <base>            each file in <base> and in the working tree

Reads paths from stdin, one a line and from the root of the repository, and
prints those that hold the same code on both sides. <base> and <head> are
commits or trees. `scripts/gate-scope.sh` calls it.

A path is printed only when all of this holds:
  - it is a regular file on both sides, with the same mode;
  - both texts can be read, differ, and are the same without the comments.
    String and character literals, that of a `doc` attribute among them, and
    indentation count as code. A blank line outside a literal does not;
  - documentation comments stand in the same places. The compiler reads one as
    an attribute, and refuses it where no item follows. The text, and the number
    of comments in a row, may differ.

Exit codes: 0 the answer was printed, any other no answer. What was printed then
is to be ignored.
"""

import os
import re
import stat
import subprocess
import sys


class Unreadable(Exception):
    """The text holds something this script cannot follow."""


# ----- the lexer -----

# What begins a comment or a literal, or a whole word: a name, with its `r#`, or
# a number. A word is taken whole, so the `r` at its end begins no raw string.
STARTS = re.compile(
    r"""//|/\*|"|'|(?:br|cr|r)#*"|(?P<word>(?:r#(?=[A-Za-z_]))?\w+)|(?P<other>[^\x00-\x7f])""",
    re.A,
)
CHARACTER = re.compile(r"'(?:\\(?:u\{[^}]*\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
# A lifetime or a label.
LIFETIME = re.compile(r"'(?:r#)?[A-Za-z_]\w*(?!['\w])", re.A)
# A name that touches the end of a literal is a part of it.
SUFFIX = re.compile(r"(?:[A-Za-z_]\w*)?", re.A)
BLOCK_EDGE = re.compile(r"/\*|\*/")
STRING_END = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
# A documentation comment of what holds it, and one of what follows it.
INNER = re.compile(r"//!|/\*!")
OUTER = re.compile(r"///(?!/)|/\*\*(?![*/])")


def pieces(text):
    """The text in order, as pairs of a kind, `code`, `literal` or `comment`, and
    a part of it."""
    if text.startswith("#!") and not re.match(r"#!\s*\[", text):
        raise Unreadable("a line for the shell")
    out, at, after = [], 0, 0
    while found := STARTS.search(text, after):
        start, opening = found.start(), found.group()
        if found["other"]:
            raise Unreadable("a character that may be one of a name")
        if found["word"]:
            after = found.end()
            continue
        kind = "literal"
        if opening == "//":
            kind, end = "comment", text.find("\n", start)
            end = len(text) if end < 0 else end
        elif opening == "/*":
            kind, end, depth = "comment", found.end(), 1
            while depth:
                edge = BLOCK_EDGE.search(text, end)
                if not edge:
                    raise Unreadable("a block comment without an end")
                depth += 1 if edge.group() == "/*" else -1
                end = edge.end()
        elif opening == "'":
            closing = CHARACTER.match(text, start)
            if not closing:
                lifetime = LIFETIME.match(text, start)
                if not lifetime:
                    raise Unreadable("a quote of no character and no lifetime")
                after = lifetime.end()
                continue
            end = closing.end()
        elif opening == '"':
            closing = STRING_END.match(text, found.end())
            if not closing:
                raise Unreadable("a string without an end")
            end = closing.end()
        else:
            closing = '"' + "#" * opening.count("#")
            end = text.find(closing, found.end())
            if end < 0:
                raise Unreadable("a raw string without an end")
            end += len(closing)
        if kind == "literal":
            end = SUFFIX.match(text, end).end()
        out += [("code", text[at:start]), (kind, text[start:end])]
        at = after = end
    out.append(("code", text[at:]))
    return [(kind, part) for kind, part in out if part]


# ----- the code -----

# Beside one of these, two tokens stay two without a space between them.
APART = set("()[]{},;")


def code_lines(source):
    """The lines that hold code, without comments. White space beside a comment
    goes with it, but for the indentation of the line, and a space that keeps two
    tokens apart stays. A literal is in one line, whatever it holds. Documentation
    comments with no code between them, all inner or all outer, are one line,
    `//!` or `///`, which ends the line of the code before them."""
    lines, line, beside, documentation = [], "", False, ""
    for kind, part in pieces(source):
        if kind == "comment":
            beside = True
            mark = "//!" if INNER.match(part) else "///" if OUTER.match(part) else ""
            if mark and mark != documentation:
                line = line.rstrip(" \t")
                lines += [line, mark] if line else [mark]
                line, documentation = "", mark
            continue
        if part.strip():
            documentation = ""
        for number, text in enumerate(part.split("\n") if kind == "code" else [part]):
            if number:
                line = line.rstrip(" \t") if beside else line
                if line.strip():
                    lines.append(line)
                line, beside = "", False
            if beside:
                text = text.lstrip(" \t") if kind == "code" else text
                if not text:
                    continue
                before = line.rstrip(" \t")
                if before:
                    space = before != line or not {before[-1], text[0]} & APART
                    line = before + (" " if space else "")
                beside = False
            line += text
    line = line.rstrip(" \t") if beside else line
    return lines + [line] if line.strip() else lines


def same_code(before, after):
    """Whether the two texts differ, and in comments alone."""
    return before != after and code_lines(before) == code_lines(after)


# ----- the files -----


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def files_of(tree):
    """The mode and the object of each file of a commit or a tree."""
    name = git("rev-parse", "--verify", "--quiet", "--end-of-options", tree + "^{tree}")
    listed = git("ls-tree", "-r", "-z", "--full-tree", name.decode().strip())
    found = {}
    for entry in filter(None, listed.split(b"\0")):
        about, path = entry.split(b"\t", 1)
        mode, _, name = about.split(b" ")
        found[path] = mode, name.decode()
    return found


def committed(files, path):
    mode, name = files[path]
    return mode, git("cat-file", "blob", name).decode()


def on_disk(path):
    status = os.lstat(path)
    if not stat.S_ISREG(status.st_mode):
        raise Unreadable("no regular file")
    with open(path, "rb") as f:
        text = f.read().decode()
    return b"100755" if status.st_mode & stat.S_IXUSR else b"100644", text


def main(argv):
    if len(argv) not in (1, 2):
        sys.exit(f"usage: {os.path.basename(__file__)} <base> [<head>] < paths")
    base = files_of(argv[0])
    head = files_of(argv[1]) if len(argv) == 2 else None
    for path in sys.stdin.buffer.read().split(b"\n"):
        if not path.endswith(b".rs"):
            continue
        try:
            mode, before = committed(base, path)
            if mode not in (b"100644", b"100755"):
                continue
            mode_after, after = on_disk(path) if head is None else committed(head, path)
            same = mode == mode_after and same_code(before, after)
        # A file that is on one side alone, or that cannot be read.
        except (KeyError, OSError, UnicodeDecodeError, Unreadable, subprocess.CalledProcessError):
            continue
        if same:
            sys.stdout.buffer.write(path + b"\n")


if __name__ == "__main__":
    main(sys.argv[1:])
