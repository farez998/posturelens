"""A small YAML-subset parser, enough for Sigma detection rules.

Supports block mappings and sequences by indentation, ``- `` list items
(including mappings inside list items), inline ``[a, b]`` lists and
``{a: b}`` maps, quoted and plain scalars, booleans, null, integers and floats,
``|`` and ``>`` block scalars, comments and ``---`` document separators.

It deliberately does not support anchors, aliases, tags or complex keys:
Sigma rules don't use them, and refusing them keeps the parser predictable.
"""

from __future__ import annotations

import re
from typing import Any


class YamlError(ValueError):
    pass


_INT = re.compile(r"^[-+]?\d+$")
_FLOAT = re.compile(r"^[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$")


def _strip_comment(line: str) -> str:
    """Remove a trailing comment that is not inside quotes."""
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _split_inline(body: str) -> list[str]:
    """Split the inside of an inline [..] or {..} on top-level commas."""
    parts, depth, quote, cur = [], 0, None, ""
    for ch in body:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def scalar(text: str) -> Any:
    """Convert a scalar token into a Python value."""
    text = text.strip()
    if text == "":
        return None
    if text[0] == text[-1] and text[0] in "'\"" and len(text) >= 2:
        inner = text[1:-1]
        return inner.replace("''", "'") if text[0] == "'" else inner.replace('\\"', '"')
    if text.startswith("[") and text.endswith("]"):
        return [scalar(p) for p in _split_inline(text[1:-1])]
    if text.startswith("{") and text.endswith("}"):
        out = {}
        for part in _split_inline(text[1:-1]):
            key, _, value = part.partition(":")
            out[_key(key)] = scalar(value)
        return out
    low = text.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if _INT.match(text):
        return int(text)
    if _FLOAT.match(text):
        return float(text)
    return text


def _key(text: str) -> str:
    """Mapping keys stay strings (so a key like 'on' is not turned into True)."""
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


def _split_key(content: str) -> tuple[str, str] | None:
    """Split ``key: value`` outside quotes. Returns None if not a mapping line."""
    quote = None
    for i, ch in enumerate(content):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == ":" and (i + 1 == len(content) or content[i + 1] in " \t"):
            return content[:i].strip(), content[i + 1:].strip()
    return None


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines: list[tuple[int, str, str]] = []  # (indent, content, raw)
        for raw in text.splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                self.lines.append((-1, "", raw))
                continue
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raise YamlError("tabs are not allowed for indentation")
            content = _strip_comment(raw.strip())
            self.lines.append((len(raw) - len(raw.lstrip()), content, raw))
        self.i = 0

    def _skip_blank(self) -> None:
        while self.i < len(self.lines) and self.lines[self.i][0] == -1:
            self.i += 1

    def parse_block(self, indent: int) -> Any:
        self._skip_blank()
        if self.i >= len(self.lines):
            return None
        ind, content, _ = self.lines[self.i]
        if ind < indent:
            return None
        if content.startswith("- ") or content == "-":
            return self._parse_seq(ind)
        return self._parse_map(ind)

    def _block_scalar(self, style: str, parent_indent: int) -> str:
        collected: list[str] = []
        block_indent = None
        while self.i < len(self.lines):
            ind, _, raw = self.lines[self.i]
            if ind == -1:
                collected.append("")
                self.i += 1
                continue
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            collected.append(raw[block_indent:])
            self.i += 1
        while collected and collected[-1] == "":
            collected.pop()
        if style.startswith(">"):
            return " ".join(line.strip() for line in collected if line.strip())
        return "\n".join(collected)

    def _value_after_key(self, rest: str, indent: int) -> Any:
        if rest in ("|", ">", "|-", ">-", "|+", ">+"):
            return self._block_scalar(rest, indent)
        if rest == "":
            self._skip_blank()
            if self.i < len(self.lines):
                nxt_ind, nxt, _ = self.lines[self.i]
                if nxt_ind > indent or (nxt_ind == indent and nxt.startswith("- ")):
                    return self.parse_block(nxt_ind)
            return None
        return scalar(rest)

    def _parse_map(self, indent: int) -> dict:
        out: dict = {}
        while True:
            self._skip_blank()
            if self.i >= len(self.lines):
                break
            ind, content, _ = self.lines[self.i]
            if ind < indent:
                break
            if ind > indent:
                raise YamlError(f"unexpected indentation at line {self.i + 1}")
            if content.startswith("- "):
                break
            kv = _split_key(content)
            if kv is None:
                raise YamlError(f"expected 'key: value' at line {self.i + 1}: {content!r}")
            key, rest = kv
            self.i += 1
            out[_key(key)] = self._value_after_key(rest, indent)
        return out

    def _parse_seq(self, indent: int) -> list:
        out: list = []
        while True:
            self._skip_blank()
            if self.i >= len(self.lines):
                break
            ind, content, raw = self.lines[self.i]
            if ind != indent or not (content.startswith("- ") or content == "-"):
                break
            item = content[2:].strip() if content != "-" else ""
            if item == "":
                self.i += 1
                out.append(self.parse_block(indent + 1))
                continue
            kv = _split_key(item)
            if kv is not None and not item.startswith(("'", '"', "[", "{")):
                # A mapping that starts on the list line: re-read it as a map
                # whose indentation is the column after "- ".
                child_indent = ind + 2
                self.lines[self.i] = (child_indent, item, raw)
                out.append(self._parse_map(child_indent))
            else:
                self.i += 1
                out.append(scalar(item))
        return out


def loads_all(text: str) -> list[Any]:
    """Parse every document in a YAML stream."""
    docs, current = [], []
    for line in text.splitlines():
        if line.strip() == "---":
            docs.append("\n".join(current))
            current = []
        else:
            current.append(line)
    docs.append("\n".join(current))
    out = []
    for doc in docs:
        if not doc.strip():
            continue
        parser = _Parser(doc)
        out.append(parser.parse_block(0))
        parser._skip_blank()
        if parser.i < len(parser.lines):
            raise YamlError(f"could not parse line {parser.i + 1}: {parser.lines[parser.i][2]!r}")
    return out


def loads(text: str) -> Any:
    docs = loads_all(text)
    return docs[0] if docs else None
