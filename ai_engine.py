"""Simulated AI engine for security insights (no external API)."""

from __future__ import annotations

import re
from typing import Any, Dict, List


def generate_ai_insights(findings: List[Dict[str, Any]], raw_logs: Any) -> Dict[str, Any]:
    """
    Generate simulated expert-level security insights.

    Returns:
    {
      "summary": "...",
      "insights": [...],
      "source": "simulated-ai"
    }
    """
    types = {str(f.get("type", "")).lower() for f in findings if isinstance(f, dict)}
    log_text = _normalize_raw_logs(raw_logs).lower()

    login_failed_count = len(re.findall(r"\blogin failed\b|\bfailed login\b", log_text))
    has_stack_trace = bool(
        re.search(
            r"\btraceback\b|\bstack trace\b|\bexception\b|^\s*at\s+|^\s*file\s+",
            log_text,
            re.IGNORECASE | re.MULTILINE,
        )
    )

    insights: List[str] = []

    if "password" in types:
        insights.append(
            "Critical vulnerability: Plaintext password detected in logs. This can lead to account compromise."
        )
    if "api_key" in types:
        insights.append(
            "High risk: API key exposure detected. This may allow unauthorized system access."
        )
    if login_failed_count >= 2:
        insights.append(
            "Suspicious activity: Multiple failed login attempts detected, possible brute-force attack."
        )
    if has_stack_trace:
        insights.append("Information leakage: Stack trace reveals internal system details.")

    if "token" in types:
        insights.append(
            "Session security concern: Exposed authentication token indicators suggest potential replay or session hijacking risk."
        )
    if "email" in types and "password" not in types and "api_key" not in types:
        insights.append(
            "Data handling warning: Personal contact information appears in operational logs and should be masked before retention."
        )

    insights = _dedupe(insights)[:5]

    summary = (
        "Security assessment indicates actionable exposure signals in application telemetry; immediate containment and credential hygiene are recommended."
        if insights
        else "Security assessment completed with no high-confidence compromise indicators in the provided sample, but continued monitoring is advised."
    )

    return {"summary": summary, "insights": insights, "source": "simulated-ai"}


def _normalize_raw_logs(raw_logs: Any) -> str:
    if raw_logs is None:
        return ""
    if isinstance(raw_logs, str):
        return raw_logs
    if isinstance(raw_logs, list):
        parts: List[str] = []
        for item in raw_logs:
            if isinstance(item, dict):
                parts.append(str(item.get("text", "") or ""))
            else:
                parts.append(str(item))
        return "\n".join(parts)
    return str(raw_logs)


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for x in items:
        if x in seen:
            continue
        seen.add(x)
        out.append(x)
    return out

