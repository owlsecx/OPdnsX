from __future__ import annotations

from typing import Any, Dict, List, Set
import stat

from .config import CONFIG
from .document_model import Doc
from .fs_context import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — FILE OWNERSHIP / PERMISSIONS
# ═══════════════════════════════════════════════════════════════


def check_perms(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    secret_ok = True
    seen_dirs: Set[str] = set()
    for p in d.paths:
        disp = d.disp(p)
        ms = mode_str(p)
        if is_world_writable(p):
            ff.append(finding("OPX-088", file=disp, evidence="mode " + ms))
        elif is_group_writable(p):
            ff.append(finding("OPX-091", file=disp, evidence="mode " + ms))
        if disp in d.secret_files:
            if is_world_readable(p):
                ff.append(finding("OPX-089", file=disp, evidence="mode " + ms + ", contains secrets"))
                secret_ok = False
            elif is_group_readable(p):
                ff.append(finding("OPX-090", file=disp, evidence="mode " + ms + ", contains secrets"))
        try:
            st = p.stat()
            if st.st_uid != 0:
                ff.append(finding("OPX-094", file=disp, evidence="uid " + str(st.st_uid) + ", mode " + ms))
        except OSError:
            pass
        par = p.parent
        if str(par) not in seen_dirs:
            seen_dirs.add(str(par))
            m = file_mode(par)
            if m is not None and m & stat.S_IWOTH and not m & stat.S_ISVTX and par not in d.include_dirs:
                ff.append(finding("OPX-092", file=d.disp(par), evidence="mode " + mode_str(par)))
    for inc in d.include_dirs:
        if is_world_writable(inc) or is_group_writable(inc):
            ff.append(finding("OPX-093", file=d.disp(inc), evidence="mode " + mode_str(inc)))
    if d.secret_files and secret_ok:
        ff.append(finding("OPX-095", file=d.display, evidence=str(len(d.secret_files)) + " secret-bearing file(s)"))
    return ff
