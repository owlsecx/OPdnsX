from __future__ import annotations

from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import re
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .config import CONFIG
from .fs_context import is_reference, tb
from .knowledge_base import _ALIASES, _LEGACY_TERMS, _REMOVED, _SECRET_KEY_RE, _YAML_MAP
from .lua_helpers import lua_balanced, lua_strings, lua_strip_comments
from .rule_catalogue import finding
from .yaml_lite import parse_yaml_lite

if _TYPE_CHECKING:
    from .fs_context import Ctx

# ═══════════════════════════════════════════════════════════════
# DOCUMENT MODEL  (one daemon configuration incl. include-dir)
# ═══════════════════════════════════════════════════════════════


_LUA_CALL_RE = re.compile(
    r"\b(setKey|controlSocket|webserver|setWebserverConfig|setACL|addACL|setConsoleACL|addConsoleACL|"
    r"addLocal|setLocal|addTLSLocal|addDOHLocal|addDOQLocal|addDOH3Local|setSecurityPollSuffix|"
    r"includeDirectory|setVerbose|LogAction|MaxQPSIPRule|MaxQPSRule|dynBlockRulesGroup|addDynBlocks|"
    r"setDynBlocksAction|exceedQRate|newServer|setConsoleACL)\s*\(")

_MAX_READ = 4 * 1024 * 1024

def _is_yaml(p: Path) -> bool:
    """True if the first setting is a YAML section, not `name=value`."""
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    first = next((ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")
                  and ln.strip() != "---"), "")
    return re.match(r"[a-z_]+:\s*(?:#.*)?$", first) is not None


class Doc:
    def __init__(self, product: str, main: Path, ctx: "Ctx", display: str) -> None:
        self.product = product
        self.main = main
        self.ctx = ctx
        self.display = display
        self.fmt = "lua" if product == "dnsdist" else ("yaml" if main.suffix.lower() in (".yml", ".yaml")
                                                        else "conf")
        if self.fmt == "conf" and product == "recursor" and _is_yaml(main):
            self.fmt = "yaml"           # Recursor 5 reads YAML from recursor.conf too
        self.paths: List[Path] = []
        self.texts: Dict[str, str] = {}
        self.kv: Dict[str, Tuple[str, str, int]] = {}
        self.raw_keys: Dict[str, str] = {}
        self.pre: List[Dict[str, Any]] = []
        self.read_errors: List[Tuple[str, str]] = []
        self.secret_files: Set[str] = set()
        self.include_dirs: List[Path] = []
        self.calls: List[Tuple[str, str, str, int]] = []
        self.lua_bodies: Dict[str, str] = {}
        self.yaml_data: Dict[str, Any] = {}

    # ── loading ──────────────────────────────────────────────────────────────
    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    def _read(self, p: Path) -> Optional[str]:
        try:
            if p.stat().st_size > _MAX_READ:
                self.read_errors.append((self.disp(p), "file larger than 4 MiB — skipped"))
                return None
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_errors.append((self.disp(p), type(e).__name__ + ": " + str(e)))
            return None
        self.paths.append(p)
        self.texts[self.disp(p)] = text
        return text

    def load(self) -> "Doc":
        if self.fmt == "lua":
            self._load_lua(self.main, 0)
        elif self.fmt == "yaml":
            self._load_yaml(self.main, 0)
        else:
            self._load_conf(self.main, 0)
        return self

    def _set(self, k: str, v: str, disp: str, ln: int, append: bool = False) -> None:
        k = k.lower()
        if k in _LEGACY_TERMS:
            self.pre.append(finding("OPX-022", evidence=k + " → " + _ALIASES[k], file=disp, line=ln))
        elif k in _REMOVED:
            self.pre.append(finding("OPX-098", evidence=k + ": " + _REMOVED[k], file=disp, line=ln))
        orig = k
        k = _ALIASES.get(k, k)
        if k in self.kv and not append and self.fmt == "conf":
            self.pre.append(finding("OPX-096", file=disp, line=ln,
                                    evidence=k + " (also at " + self.kv[k][1] + ":" + str(self.kv[k][2]) + ")"))
        if append and k in self.kv and self.kv[k][0]:
            v = self.kv[k][0] + ", " + v
        self.kv[k] = (v, disp, ln)
        self.raw_keys[k] = orig
        if _SECRET_KEY_RE.search(k) and v and not is_reference(v):
            self.secret_files.add(disp)

    def _load_conf(self, p: Path, depth: int) -> None:
        text = self._read(p)
        if text is None:
            return
        disp = self.disp(p)
        for ln, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            s = s.split("#", 1)[0].strip()
            if s.startswith("--"):
                s = s[2:]
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(\+?=)\s*(.*)$", s)
            if not m:
                self.pre.append(finding("OPX-097", file=disp, line=ln,
                                        evidence="unparsable: " + s.split()[0][:32] if s.split() else "?"))
                continue
            self._set(m.group(1), m.group(3).strip(), disp, ln, append=(m.group(2) == "+="))
        if depth == 0:
            inc = self.get("include-dir")
            if inc:
                d = self.ctx.real(inc, p.parent)
                if path_is_dir(d):
                    self.include_dirs.append(d)
                    for f in sorted(d.glob("*.conf"))[: int(CONFIG.get("max_files", 400))]:
                        if path_is_file(f):
                            self._load_conf(f, 1)

    def _flatten(self, obj: Any, prefix: str, lm: Dict[str, int], disp: str) -> None:
        if not isinstance(obj, dict):
            return
        for k, v in obj.items():
            path = prefix + str(k)
            if isinstance(v, dict):
                self._flatten(v, path + ".", lm, disp)
                continue
            name = _YAML_MAP.get(path) or path.split(".")[-1].replace("_", "-")
            ln = lm.get(path, 0)
            if name in ("forward-zones", "forward-zones-recurse") and isinstance(v, list):
                plain, rec = [], []
                for it in v:
                    if isinstance(it, dict):
                        fw = it.get("forwarders") or []
                        fw = fw if isinstance(fw, list) else [fw]
                        ent = str(it.get("zone", "?")) + "=" + ";".join(str(x) for x in fw)
                        (rec if (tb(it.get("recurse")) or name == "forward-zones-recurse") else plain).append(ent)
                if plain:
                    self._set("forward-zones", ", ".join(plain), disp, ln, append=True)
                if rec:
                    self._set("forward-zones-recurse", ", ".join(rec), disp, ln, append=True)
                continue
            if isinstance(v, list):
                sv = ", ".join("" if x is None else str(x) for x in v if not isinstance(x, dict))
            elif v is None:
                sv = ""
            else:
                sv = str(v)
            self._set(name, sv, disp, ln)

    def _load_yaml(self, p: Path, depth: int) -> None:
        text = self._read(p)
        if text is None:
            return
        disp = self.disp(p)
        data, lm, errs = parse_yaml_lite(text)
        for ln, why in errs:
            self.pre.append(finding("OPX-097", file=disp, line=ln, evidence=why))
        if depth == 0:
            self.yaml_data = data
            for sib in ("recursor.conf",):
                if p.name != sib and path_is_file(p.parent / sib):
                    self.pre.append(finding("OPX-064", file=disp, evidence="sibling " + sib + " ignored"))
        self._flatten(data, "", lm, disp)
        if depth == 0:
            inc = self.get("include-dir")
            if inc:
                d = self.ctx.real(inc, p.parent)
                if path_is_dir(d):
                    self.include_dirs.append(d)
                    for f in sorted(list(d.glob("*.yml")) + list(d.glob("*.yaml"))):
                        if path_is_file(f):
                            self._load_yaml(f, 1)

    def _load_lua(self, p: Path, depth: int) -> None:
        text = self._read(p)
        if text is None:
            return
        disp = self.disp(p)
        body = lua_strip_comments(text)
        self.lua_bodies[disp] = body
        for m in _LUA_CALL_RE.finditer(body):
            args = lua_balanced(body, m.end() - 1)
            ln = body.count("\n", 0, m.start()) + 1
            self.calls.append((m.group(1), args, disp, ln))
            if m.group(1) in ("setKey", "setWebserverConfig", "webserver") and lua_strings(args):
                self.secret_files.add(disp)
        if depth == 0:
            for name, args, _d, _l in list(self.calls):
                if name == "includeDirectory":
                    ss = lua_strings(args)
                    if ss:
                        d = self.ctx.real(ss[0], p.parent)
                        if path_is_dir(d):
                            self.include_dirs.append(d)
                            for f in sorted(d.glob("*.conf")):
                                if path_is_file(f):
                                    self._load_lua(f, 1)

    # ── accessors ────────────────────────────────────────────────────────────
    def has(self, k: str) -> bool:
        return k in self.kv

    def get(self, k: str, default: Optional[str] = None) -> Optional[str]:
        return self.kv[k][0] if k in self.kv else default

    def at(self, k: str) -> Tuple[str, int]:
        if k in self.kv:
            return self.kv[k][1], self.kv[k][2]
        return self.ctx.display(self.main), 0

    def f(self, rid: str, k: str, evidence: str = "", **kw: Any) -> Dict[str, Any]:
        fl, ln = self.at(k)
        return finding(rid, evidence=evidence, file=fl, line=ln, **kw)

    def on(self, k: str, default: bool = False) -> bool:
        v = tb(self.get(k))
        return default if v is None else v

    def call(self, *names: str) -> List[Tuple[str, str, str, int]]:
        return [c for c in self.calls if c[0] in names]
