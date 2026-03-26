"""
Risk engine.

Implements the rules you requested:
  - password -> critical
  - api_key -> high
  - email -> low
  - stack trace -> medium

The detector produces findings like:
  { "type": "email" | "api_key" | "password" | ..., "line": ..., "value": ..., "risk": ... }

The log analyzer's summarize output is expected to provide:
  log_summary["stack_trace_count"] (int)
"""

from __future__ import annotations

from typing import Any, Dict, List


TYPE_TO_LEVEL = {
    "password": "critical",
    "api_key": "high",
    "email": "low",
}

LEVEL_TO_SCORE = {
    "low": 0,  # overridden to a small non-zero if email is present
    "medium": 50,
    "high": 80,
    "critical": 100,
}


def assess_risk(
    parsed: Dict[str, Any],
    findings: List[Dict[str, Any]],
    log_summary: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Calculate risk_score and risk_level using the required deterministic rules.
    """
    _ = parsed  # reserved for future rule expansion

    finding_types = set()
    for f in findings:
        if not isinstance(f, dict):
            continue
        t = f.get("type")
        if t is None:
            continue
        finding_types.add(str(t).lower())

    stack_trace_count = int(log_summary.get("stack_trace_count", 0) or 0)
    stack_trace_present = stack_trace_count > 0

    # Priority order: critical > high > medium > low
    if "password" in finding_types:
        return {"risk_score": LEVEL_TO_SCORE["critical"], "risk_level": "critical"}
    if "api_key" in finding_types:
        return {"risk_score": LEVEL_TO_SCORE["high"], "risk_level": "high"}
    if stack_trace_present:
        return {"risk_score": LEVEL_TO_SCORE["medium"], "risk_level": "medium"}
    if "email" in finding_types:
        # Provide a non-zero signal when email is present.
        return {"risk_score": 10, "risk_level": "low"}

    return {"risk_score": 0, "risk_level": "low"}

