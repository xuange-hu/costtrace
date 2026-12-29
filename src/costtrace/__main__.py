"""CLI 入口。text/json 双出口共用同一份 Report。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ._core import SEVERITY_ORDER, analyze, gate_reached

PROG = "costtrace"


def _render_text(report) -> str:
    lines = [
        f"{PROG} report",
        f"  calls       : {report.calls}",
        f"  local_total : {report.local_total:.4f}",
        f"  billed_total: {report.billed_total:.4f}",
        f"  delta       : {report.delta:.4f}",
        "  by_model   :",
    ]
    for model, e in sorted(report.by_model.items(), key=lambda kv: -kv[1]["cost"]):
        lines.append(f"    {model:<18} calls={e['calls']:<5} cost={e['cost']:.4f}")
    lines.append("  findings    :")
    for f in sorted(report.findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9)):
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.where} {f.message}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)


def _render_json(report) -> str:
    return json.dumps({
        "calls": report.calls,
        "scanned": report.scanned,
        "local_total": report.local_total,
        "billed_total": report.billed_total,
        "delta": report.delta,
        "by_model": report.by_model,
        "findings": [{"rule": f.rule, "severity": f.severity, "where": f.where,
                      "message": f.message, "evidence": f.evidence}
                     for f in report.findings],
        "notes": report.notes,
    }, ensure_ascii=False, indent=2)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=PROG, description="trace AI call costs end-to-end, reconcile ledger with billing")
    ap.add_argument("--input", required=True, help="JSON with 'ledger' and 'billing' arrays")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--fail-on", default="none", choices=["none", "critical", "high", "medium", "low"])
    ap.add_argument("--tolerance", type=float, default=0.05)
    ap.add_argument("--expected-cache-ratio", type=float, default=0.50)
    args = ap.parse_args(argv)

    path = Path(args.input)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        print(f"{PROG}: cannot read {args.input}: {e}", file=sys.stderr)
        return 2
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        print(f"{PROG}: invalid JSON in {args.input}: {e}", file=sys.stderr)
        return 2

    report = analyze(data, tolerance=args.tolerance,
                     expected_cache_ratio=args.expected_cache_ratio)
    print(_render_json(report) if args.format == "json" else _render_text(report))
    return 1 if gate_reached(report.findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
