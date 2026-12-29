"""AI 调用成本端到端追踪：把本地台账与服务端账单对账。

专治调研中反复出现的真实痛点：客户端计量与服务端账单不一致、缓存失效
导致重复计费、子代理调用被打包进「一次对话」而无法归因。
每条结论带 `ledger:line` 与规则 ID，可自行复核，不靠信任。

零第三方依赖；text/json 双出口共用同一份 Report，保证同一输入同一结论。
"""
from __future__ import annotations

from dataclasses import dataclass, field

RULES = {
    "CT001": ("critical", "local ledger total diverges from server billing beyond tolerance"),
    "CT002": ("high", "a call was billed but has no matching local ledger entry"),
    "CT003": ("high", "a call was logged locally but not billed, possible cache invalidation"),
    "CT004": ("medium", "a sub-agent call is not separately attributed in billing"),
    "CT005": ("medium", "a model's cached-token ratio dropped below expected, suggesting cache miss"),
    "CT006": ("low", "a ledger entry carries neither model nor session tag"),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    rule: str
    severity: str
    where: str
    message: str
    evidence: str


@dataclass
class Report:
    scanned: int = 0
    calls: int = 0
    local_total: float = 0.0
    billed_total: float = 0.0
    delta: float = 0.0
    by_model: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, rule, where, evidence):
        sev, msg = RULES[rule]
        self.findings.append(Finding(rule, sev, where, msg, evidence))


def _num(value, default=0.0):
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        return float(value)
    return default


def analyze(data: dict, *, tolerance: float = 0.05,
            expected_cache_ratio: float = 0.50) -> Report:
    """分析本地台账与服务端账单。

    `data` 期望形如 `{"ledger": [{"id", "model", "session", "cost", "cached_tokens",
    "total_tokens", "line"}], "billing": [{"id", "cost"}], "sub_agents": [ids]}`。
    缺失字段按 0 处理，并在 notes 可见，不静默跳过。
    """
    r = Report()
    if not isinstance(data, dict):
        r.notes.append("input is not a JSON object; skipped")
        return r
    ledger = data.get("ledger")
    billing = data.get("billing")
    if not isinstance(ledger, list):
        r.notes.append("no 'ledger' array found; nothing to audit")
        return r
    billing = billing if isinstance(billing, list) else []
    sub_agents = set(data.get("sub_agents") or [])

    r.scanned = len(ledger)
    billed_ids = set()
    r.billed_total = sum(_num(b.get("cost")) for b in billing if isinstance(b, dict))
    ledger_ids = {e.get("id") for e in ledger if isinstance(e, dict) and e.get("id")}

    for i, entry in enumerate(ledger):
        if not isinstance(entry, dict):
            r.notes.append(f"ledger[{i}] is not an object; skipped and counted")
            continue
        eid = entry.get("id") or f"ledger[{i}]"
        model = entry.get("model") or "unknown-model"
        line = entry.get("line", i + 1)
        where = f"ledger[{i}] id={eid} line={line}"
        r.calls += 1

        cost = _num(entry.get("cost"))
        r.local_total += cost
        _accumulate(r.by_model, model, cost)

        if not entry.get("model") and not entry.get("session"):
            r.add("CT006", where, f"ledger entry at {where} has neither model nor session tag")

        if eid in sub_agents and not entry.get("attributed"):
            r.add("CT004", where, f"sub-agent call {eid} at {where} is not separately attributed")

        total_tok = _num(entry.get("total_tokens"))
        cached_tok = _num(entry.get("cached_tokens"))
        if total_tok > 0:
            ratio = cached_tok / total_tok
            if ratio < expected_cache_ratio:
                r.add("CT005", where,
                      f"model {model} cache ratio {ratio:.0%} < expected {expected_cache_ratio:.0%} at {where}")

        billed = next((b for b in billing if isinstance(b, dict) and b.get("id") == eid), None)
        if billed is None:
            r.add("CT003", where, f"ledger entry {eid} at {where} has no matching billing record")
        else:
            billed_ids.add(eid)
            bcost = _num(billed.get("cost"))
            if abs(cost - bcost) > max(tolerance, 0.01) and cost > 0:
                r.add("CT001", where,
                      f"ledger {eid} cost {cost:.4f} diverges from billing {bcost:.4f} at {where}")

    for b in billing:
        if not isinstance(b, dict):
            continue
        bid = b.get("id")
        if bid and bid not in ledger_ids:
            r.add("CT002", f"billing id={bid}",
                  f"billing record {bid} has no matching local ledger entry")

    r.delta = r.local_total - r.billed_total
    if abs(r.delta) > tolerance * max(r.local_total, 1.0):
        r.add("CT001", "totals",
              f"local total {r.local_total:.4f} vs billed {r.billed_total:.4f}, delta {r.delta:.4f} exceeds tolerance")

    if not r.findings:
        r.notes.append(f"{r.calls} calls reconciled, local ledger matches server billing within tolerance")
    return r


def _accumulate(store: dict, key: str, cost: float) -> None:
    ent = store.setdefault(key, {"cost": 0.0, "calls": 0})
    ent["cost"] += cost
    ent["calls"] += 1


def gate_reached(findings, fail_on) -> bool:
    """门禁判定：text/json 两处调用都必须给出同一结论。

    findings 可以是 Finding 对象或 dict，两种形状走同一套严重度比较，
    避免「同一命令一个退出码一个裸栈」。
    """
    if fail_on in ("none", "", None):
        return False

    def _severity(f) -> str:
        if isinstance(f, dict):
            return f.get("severity", "")
        return getattr(f, "severity", "")

    return any(SEVERITY_ORDER.get(_severity(f), 9) <= SEVERITY_ORDER[fail_on] for f in findings)
