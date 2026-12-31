from __future__ import annotations

from .presence import path_exists, path_is_dir
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .audit_helpers import _safe_run
from .checks_authoritative import audit_auth, auth_summary
from .checks_dnsdist import audit_dnsdist, dnsdist_summary
from .checks_perms import check_perms
from .checks_recursor import audit_recursor, recursor_summary
from .colour_design_system import C
from .discovery import expand_input
from .document_model import Doc
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .fs_context import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "auth":     (audit_auth, auth_summary),
    "recursor": (audit_recursor, recursor_summary),
    "dnsdist":  (audit_dnsdist, dnsdist_summary),
}

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.texts and not d.read_errors:
        d.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("OPX-102", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(d.product, d.product)
    if d.texts:
        ff.extend(d.pre)
        fn, sfn = _AUDITORS[d.product]
        ff.extend(fn(d))
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OPX-101", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        _safe_run(ff, lambda: check_perms(d), d.display)
        n_set = len(d.kv) if d.product != "dnsdist" else len(d.calls)
        ff.append(finding("OPX-100", file=d.display,
                          evidence=role + ", " + str(n_set) + (" settings, " if d.product != "dnsdist"
                                                              else " directives, ") +
                          str(len(d.paths)) + " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.main), "kind": d.product, "role": role,
        "summary": summary, "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    """targets: product → list of main config files (directories are expanded)."""
    reports: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for product in ("auth", "recursor", "dnsdist"):
        files: List[Tuple[str, Path]] = []
        for p in targets.get(product, []):
            if path_is_dir(p):
                for k, v in expand_input(p).items():
                    files.extend((k, x) for x in v)
            else:
                files.append((product, p))
        for kind, f in files:
            key = str(f.resolve()) if path_exists(f) else str(f)
            if key in seen:
                continue
            seen.add(key)
            reports.append(audit_doc(Doc(kind, f, ctx, ctx.display(f)).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OPdnsX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
