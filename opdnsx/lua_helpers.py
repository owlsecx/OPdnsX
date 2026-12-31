from __future__ import annotations

from typing import Any, Dict, List
import re

from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# LUA HELPERS  (dnsdist.conf and Lua scripts — static analysis)
# ═══════════════════════════════════════════════════════════════


def lua_strip_comments(text: str) -> str:
    """Remove -- and --[[ ]] comments, keeping newlines and string literals."""
    out: List[str] = []
    i, n, q = 0, len(text), ""
    while i < n:
        ch = text[i]
        if q:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if ch == q:
                q = ""
            i += 1
            continue
        if ch in ("'", '"'):
            q = ch; out.append(ch); i += 1; continue
        if text.startswith("--[[", i) or text.startswith("--[==[", i):
            close = "]]" if text.startswith("--[[", i) else "]==]"
            j = text.find(close, i + 4)
            j = n if j < 0 else j + len(close)
            out.append("\n" * text.count("\n", i, j))
            i = j
            continue
        if text.startswith("--", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def lua_balanced(text: str, i: int) -> str:
    """text[i] == '(' → return the argument text up to the matching ')'."""
    depth, q, j = 0, "", i
    while j < len(text):
        ch = text[j]
        if q:
            if ch == "\\":
                j += 2; continue
            if ch == q:
                q = ""
        elif ch in ("'", '"'):
            q = ch
        elif ch in "({":
            depth += 1
        elif ch in ")}":
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
        j += 1
    return text[i + 1:]

_LUA_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'')
_LUA_FIELD_RE = re.compile(r'([A-Za-z_]\w*)\s*=\s*("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|\{[^{}]*\}|[^,}\s]+)')

def lua_strings(args: str) -> List[str]:
    return [a if a is not None and a != "" or b is None else b for a, b in
            ((m.group(1), m.group(2)) for m in _LUA_STR_RE.finditer(args))]

def lua_fields(args: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in _LUA_FIELD_RE.finditer(args):
        v = m.group(2).strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[m.group(1)] = v
    return out

_LUA_DANGER = [
    ("OPX-066", re.compile(r"\b(os\.execute|io\.popen|os\.remove|os\.rename)\s*\(")),
    ("OPX-067", re.compile(r"\b(loadstring|loadfile|dofile|load)\s*\(")),
    ("OPX-070", re.compile(r"""\b(require\s*\(?\s*["'](socket|ssl\.https|socket\.http|http\.request|curl|cURL)|io\.open\s*\()""")),
]

def lua_scan(text: str, disp: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    body = lua_strip_comments(text)
    for rid, rx in _LUA_DANGER:
        for m in rx.finditer(body):
            ln = body.count("\n", 0, m.start()) + 1
            ff.append(finding(rid, evidence=m.group(0).rstrip("( ").strip(), file=disp, line=ln))
    return ff
