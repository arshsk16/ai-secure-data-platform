"""
Log analysis for anomaly signals.

This module performs lightweight, regex-based analysis of log lines to provide
actionable context to the risk engine.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union


_IP_RE = re.compile(r"\b(?:(?:\d{1,3}\.){3}\d{1,3})\b")

_AUTH_FAILURE_RE = re.compile(
    r"\b(failed login|authentication failure|invalid password|unauthorized|forbidden)\b",
    re.IGNORECASE,
)

_RATE_LIMIT_RE = re.compile(r"\b(429|too many requests|rate limit)\b", re.IGNORECASE)

_SUSPICIOUS_ACCESS_RE = re.compile(r"\b(admin|/admin|/login|/reset|/token)\b", re.IGNORECASE)

_ERROR_RE = re.compile(r"\b(exception|stack trace|traceback|internal server error|fatal)\b", re.IGNORECASE)

# Requirement keywords: explicit ERROR keyword and debug logs.
_ERROR_KEYWORD_RE = re.compile(r"\bERROR\b", re.IGNORECASE)
_DEBUG_KEYWORD_RE = re.compile(r"\bDEBUG\b", re.IGNORECASE)

# Stack traces often contain these markers.
_TRACEBACK_RE = re.compile(r"\bTraceback\b", re.IGNORECASE)
# Only match Exception, not generic ERROR (to avoid false stack trace detections).
_EXCEPTION_LINE_RE = re.compile(r"\bException\b", re.IGNORECASE)
_STACK_FRAME_RE = re.compile(r"^\s*(at\s+|File\s+).*", re.IGNORECASE)

# Repeated failures (login failed).
_LOGIN_FAILED_RE = re.compile(r"\b(login failed|failed login)\b", re.IGNORECASE)


def analyze(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """
    Analyze parsed input and return a `log_summary` dict.

    If `parsed["log_lines"]` is empty, we return zeros with `anomaly_score=0`.
    """
    log_lines: List[str] = parsed.get("log_lines", []) or []
    if not log_lines:
        return {
            "anomaly_score": 0,
            "auth_failure_count": 0,
            "rate_limit_count": 0,
            "suspicious_access_count": 0,
            "error_count": 0,
            "stack_trace_count": 0,
            "suspicious_ips": [],
        }

    return _summarize_logs(log_lines)

def analyze_logs(parsed_logs: Sequence[Union[str, Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """
    Analyze logs line-by-line and return combined findings.

    Args:
        parsed_logs:
          - list[str] where each string is a line of log text, OR
          - list[{"line": int, "text": str}] as returned by `parser.parse_log()`.

    Returns:
        A combined findings list. Each finding groups tags for a single line:
        [
          {"line": 2, "text": "...", "tags": ["error", "debug leak"]},
          ...
        ]
    """
    # First pass: compute repeated login failures across the whole input.
    login_failed_count = 0
    for item in parsed_logs:
        text = _line_text_from_item(item)
        if _LOGIN_FAILED_RE.search(text):
            login_failed_count += 1

    repeated_login = login_failed_count >= 2

    findings: List[Dict[str, Any]] = []
    for idx, item in enumerate(parsed_logs, start=1):
        # Prefer explicit line numbers when provided; otherwise use 1-based index.
        if isinstance(item, dict):
            line_no = int(item.get("line", 0) or 0) or idx
        else:
            line_no = idx
        text = _line_text_from_item(item)
        if not text.strip():
            continue

        tags: Set[str] = set()

        if _ERROR_KEYWORD_RE.search(text) or _ERROR_RE.search(text):
            tags.add("error")

        # Stack trace detection: tag as error + (optional) stack trace indicator.
        if _TRACEBACK_RE.search(text) or _EXCEPTION_LINE_RE.search(text) or _STACK_FRAME_RE.search(text):
            tags.add("error")
            tags.add("stack trace")

        # Debug logs: tag as debug leak if DEBUG lines appear.
        if _DEBUG_KEYWORD_RE.search(text):
            tags.add("debug leak")

        if repeated_login and _LOGIN_FAILED_RE.search(text):
            tags.add("suspicious activity")
        elif _LOGIN_FAILED_RE.search(text):
            # Single failures can still be suspicious, but repeated ones are stronger.
            tags.add("suspicious activity")

        # Emit only lines with at least one tag.
        if tags:
            findings.append({"line": line_no, "text": text, "tags": sorted(tags)})

    return findings


def _summarize_logs(log_lines: List[str]) -> Dict[str, Any]:
    auth_failure_count = 0
    rate_limit_count = 0
    suspicious_access_count = 0
    error_count = 0
    stack_trace_count = 0
    suspicious_ips: Set[str] = set()

    for line in log_lines:
        line_stripped = (line or "").strip()
        if not line_stripped:
            continue

        if _AUTH_FAILURE_RE.search(line_stripped):
            auth_failure_count += 1
            suspicious_ips.update(_extract_ips(line_stripped))

        if _RATE_LIMIT_RE.search(line_stripped):
            rate_limit_count += 1

        if _SUSPICIOUS_ACCESS_RE.search(line_stripped):
            suspicious_access_count += 1
            suspicious_ips.update(_extract_ips(line_stripped))

        if _ERROR_RE.search(line_stripped):
            error_count += 1

        # Stack trace detection for risk scoring.
        if _TRACEBACK_RE.search(line_stripped) or _EXCEPTION_LINE_RE.search(line_stripped) or _STACK_FRAME_RE.search(line_stripped):
            stack_trace_count += 1

    anomaly_score = _compute_anomaly_score(
        auth_failure_count=auth_failure_count,
        rate_limit_count=rate_limit_count,
        suspicious_access_count=suspicious_access_count,
        error_count=error_count,
    )

    return {
        "anomaly_score": anomaly_score,
        "auth_failure_count": auth_failure_count,
        "rate_limit_count": rate_limit_count,
        "suspicious_access_count": suspicious_access_count,
        "error_count": error_count,
        "stack_trace_count": stack_trace_count,
        "suspicious_ips": sorted(suspicious_ips)[:20],
    }


def _extract_ips(line: str) -> Set[str]:
    ips = set(_IP_RE.findall(line))
    # Basic sanity check to avoid capturing bogus values.
    valid: Set[str] = set()
    for ip in ips:
        parts = ip.split(".")
        if len(parts) != 4:
            continue
        if all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            valid.add(ip)
    return valid


def _compute_anomaly_score(
    auth_failure_count: int,
    rate_limit_count: int,
    suspicious_access_count: int,
    error_count: int,
) -> int:
    """
    Heuristic scoring: scale counts into a 0-100 signal.
    """
    score = 0

    # Higher weight for auth failures and rate limiting.
    score += min(40, auth_failure_count * 5)
    score += min(30, rate_limit_count * 10)
    score += min(20, suspicious_access_count * 4)
    score += min(20, error_count * 3)

    # Cap to 100.
    return int(min(100, score))


def _line_text_from_item(item: Union[str, Dict[str, Any]]) -> str:
    if isinstance(item, str):
        return item
    if not isinstance(item, dict):
        return ""
    return str(item.get("text", "") or "")


def _line_number_and_text(item: Union[str, Dict[str, Any]]) -> Tuple[int, str]:
    # Kept for backwards compatibility if any future callers use it directly.
    if isinstance(item, str):
        return 0, item
    if not isinstance(item, dict):
        return 0, ""
    ln = int(item.get("line", 0) or 0)
    text = str(item.get("text", "") or "")
    return ln, text

