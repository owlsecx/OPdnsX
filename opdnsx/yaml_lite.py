from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# YAML-LITE PARSER  (recursor.yml: maps, block / flow lists)
# ═══════════════════════════════════════════════════════════════


def _yaml_strip_comment(s: str) -> str:
    q = ""
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = ""
        elif ch in ("'", '"'):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s

def _yaml_lines(text: str) -> List[List[Any]]:
    out: List[List[Any]] = []
    for ln, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if not st or st.startswith("#") or st in ("---", "..."):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        c = _yaml_strip_comment(st)
        if c:
            out.append([indent, c, ln])
    return out

def _yaml_scalar(v: str) -> Any:
    v = v.strip()
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        return [_yaml_scalar(x) for x in inner.split(",") if x.strip()] if inner else []
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    if v in ("~", "null", "Null", "NULL"):
        return None
    return v

_YAML_KV_RE = re.compile(r"""^("[^"]*"|'[^']*'|[^:#'"\s][^:#]*?)\s*:(?:\s+(.*))?$""")

def _yaml_kv(c: str) -> Optional[Tuple[str, str]]:
    m = _YAML_KV_RE.match(c)
    if not m:
        return None
    return m.group(1).strip("'\""), (m.group(2) or "").strip()

def _is_item(c: str) -> bool:
    return c == "-" or c.startswith("- ")

def _yaml_block(L: List[List[Any]], i: int, indent: int, lm: Dict[str, int], prefix: str,
                errs: List[Tuple[int, str]]) -> Tuple[Any, int]:
    if _is_item(L[i][1]):
        return _yaml_list(L, i, indent, lm, prefix, errs)
    return _yaml_map(L, i, indent, lm, prefix, errs)

def _yaml_map(L: List[List[Any]], i: int, indent: int, lm: Dict[str, int], prefix: str,
              errs: List[Tuple[int, str]]) -> Tuple[Dict[str, Any], int]:
    obj: Dict[str, Any] = {}
    n = len(L)
    while i < n:
        ind, c, ln = L[i]
        if ind < indent or (ind == indent and _is_item(c)):
            break
        if ind > indent:
            errs.append((ln, "unexpected indentation"))
            i += 1
            continue
        kv = _yaml_kv(c)
        if not kv:
            errs.append((ln, "not a key: value pair"))
            i += 1
            continue
        k, rest = kv
        path = prefix + k
        lm[path] = ln
        i += 1
        if rest in ("|", ">", "|-", ">-", "|+", ">+"):
            buf = []
            while i < n and L[i][0] > indent:
                buf.append(L[i][1])
                i += 1
            obj[k] = "\n".join(buf)
        elif rest:
            obj[k] = _yaml_scalar(rest)
        elif i < n and L[i][0] > indent:
            obj[k], i = _yaml_block(L, i, L[i][0], lm, path + ".", errs)
        elif i < n and L[i][0] == indent and _is_item(L[i][1]):
            obj[k], i = _yaml_list(L, i, indent, lm, path + ".", errs)
        else:
            obj[k] = None
    return obj, i

def _yaml_list(L: List[List[Any]], i: int, indent: int, lm: Dict[str, int], prefix: str,
               errs: List[Tuple[int, str]]) -> Tuple[List[Any], int]:
    arr: List[Any] = []
    n = len(L)
    while i < n:
        ind, c, ln = L[i]
        if ind != indent or not _is_item(c):
            break
        rest = c[1:].lstrip()
        off = len(c) - len(rest)
        if not rest:
            i += 1
            if i < n and L[i][0] > indent:
                v, i = _yaml_block(L, i, L[i][0], lm, prefix + str(len(arr)) + ".", errs)
            else:
                v = None
        elif _yaml_kv(rest) and not rest.startswith(("'", '"', "[", "{")):
            L[i] = [indent + off, rest, ln]
            v, i = _yaml_map(L, i, indent + off, lm, prefix + str(len(arr)) + ".", errs)
        else:
            v = _yaml_scalar(rest)
            i += 1
        arr.append(v)
    return arr, i

def parse_yaml_lite(text: str) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[int, str]]]:
    L = _yaml_lines(text)
    lm: Dict[str, int] = {}
    errs: List[Tuple[int, str]] = []
    data: Dict[str, Any] = {}
    i = 0
    while i < len(L):
        start = i
        obj, i = _yaml_block(L, i, L[i][0], lm, "", errs)
        if isinstance(obj, dict):
            data.update(obj)
        else:
            errs.append((L[start][2], "top-level YAML must be a mapping"))
        if i == start:
            errs.append((L[i][2], "unparsable YAML line"))
            i += 1
    return data, lm, errs
