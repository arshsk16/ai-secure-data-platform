"""
Sensitive data + attack-pattern detection.

This module is intentionally rule-based (regex and simple heuristics) so it can run
offline and safely. You can swap these rules for ML later without changing the API.
"""

from __future__ import annotations

import io
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional, Pattern, Tuple

import parser


SEVERITY_LEVELS = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}


Finding = Dict[str, Any]


# Detector output uses lower-case risk values as requested.
RISK_VALUES = {"low", "medium", "high", "critical"}
RISK_WEIGHTS = {
    "low": 1,
    "medium": 2,
    "high": 4,
    "critical": 7,
}

# Compiled regex patterns for the requested detections.
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b")
# Match API keys prefixed with `sk-...`.
# Relaxed length requirement so short example keys like `sk-prod-xyz` are detected.
_API_KEY_RE = re.compile(r"\b(sk-[A-Za-z0-9_-]{6,})\b")

# Capture password value after password=...
_PASSWORD_RE = re.compile(
    r"(?i)\bpassword\s*=\s*['\"]?([^'\"\s;,\)]+)",
)

# Token patterns (JWT, Bearer tokens, and token= key/value).
_JWT_RE = re.compile(
    r"\b([A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\._-]{10,})\b")
_TOKEN_KV_RE = re.compile(
    r"(?i)\b(?:token|access_token|refresh_token|id_token)\s*[:=]\s*['\"]?([A-Za-z0-9\._-]{8,})['\"]?"
)


def detect(parsed: Dict[str, Any]) -> List[Finding]:
    """
    Regex-based detection with line numbers.

    Returns findings with the required schema:
    [
      { "type": "email", "value": "...", "line": 2, "risk": "low" },
      ...
    ]

    Note: this function is designed to work with `parser.parse_input()`, where
    the input is already normalized into `parsed["text"]` and (optionally)
    `parsed["log_lines"]`.
    """
    lines = _iter_input_lines(parsed)

    # Per-type caps to keep output bounded on extremely large inputs.
    limits: Dict[str, int] = {
        "email": 50,
        "phone": 50,
        "api_key": 10,
        "password": 10,
        "token": 20,
    }
    counts: Dict[str, int] = {}
    out: List[Finding] = []

    for line_no, line_text in lines:
        # Email
        for m in _EMAIL_RE.finditer(line_text):
            _add_finding(
                out=out,
                counts=counts,
                limits=limits,
                f={
                    "type": "email",
                    "value": m.group(0),
                    "line": line_no,
                    "risk": "low",
                },
            )

        # Phone
        for m in _PHONE_RE.finditer(line_text):
            _add_finding(
                out=out,
                counts=counts,
                limits=limits,
                f={
                    "type": "phone",
                    "value": m.group(0),
                    "line": line_no,
                    "risk": "medium",
                },
            )

        # sk-... API keys
        for m in _API_KEY_RE.finditer(line_text):
            _add_finding(
                out=out,
                counts=counts,
                limits=limits,
                f={
                    "type": "api_key",
                    "value": _redact_secret(m.group(1)),
                    "line": line_no,
                    "risk": "critical",
                },
            )

        # password=...
        for m in _PASSWORD_RE.finditer(line_text):
            _add_finding(
                out=out,
                counts=counts,
                limits=limits,
                f={
                    "type": "password",
                    "value": _redact_secret(m.group(1)),
                    "line": line_no,
                    "risk": "critical",
                },
            )

        # Tokens
        for m in _JWT_RE.finditer(line_text):
            _add_finding(
                out=out,
                counts=counts,
                limits=limits,
                f={
                    "type": "token",
                    "value": _redact_secret(m.group(1)),
                    "line": line_no,
                    "risk": "high",
                },
            )

        for m in _BEARER_RE.finditer(line_text):
            _add_finding(
                out=out,
                counts=counts,
                limits=limits,
                f={
                    "type": "token",
                    "value": _redact_secret(m.group(1)),
                    "line": line_no,
                    "risk": "critical",
                },
            )

        for m in _TOKEN_KV_RE.finditer(line_text):
            _add_finding(
                out=out,
                counts=counts,
                limits=limits,
                f={
                    "type": "token",
                    "value": _redact_secret(m.group(1)),
                    "line": line_no,
                    "risk": "critical",
                },
            )

    # Basic risk ordering: critical/high first.
    out.sort(key=lambda f: (-RISK_WEIGHTS.get(str(f.get("risk")).lower(), 0), f.get("line", 0)))
    return out


def detect_from_text(content: str) -> List[Finding]:
    """Convenience function for detecting findings from a raw log/text string."""
    if content is None:
        return []
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    return detect({"text": content, "log_lines": []})


def _iter_input_lines(parsed: Dict[str, Any]) -> Iterator[Tuple[int, str]]:
    """
    Yield (line_no, text) from `parsed`.

    Uses `parsed["log_lines"]` when available; otherwise streams `parsed["text"]`
    line-by-line to avoid extra allocations.
    """
    log_lines = parsed.get("log_lines", None)
    if isinstance(log_lines, list) and log_lines:
        for idx, line in enumerate(log_lines, start=1):
            if line is None:
                continue
            yield idx, str(line)
        return

    text = parsed.get("text", "") or ""
    reader = io.StringIO(text)
    for line_no, raw_line in enumerate(reader, start=1):
        yield line_no, raw_line.rstrip("\r\n")


def _add_finding(
    out: List[Finding],
    counts: Dict[str, int],
    limits: Dict[str, int],
    f: Finding,
) -> None:
    f_type = str(f.get("type", "unknown"))
    limit = limits.get(f_type, 1000)
    seen = counts.get(f_type, 0)
    if seen >= limit:
        return
    out.append(f)
    counts[f_type] = seen + 1


def _redact_secret(value: str, keep_front: int = 6, keep_tail: int = 4) -> str:
    """
    Redact secrets/tokens while keeping enough context to trace the match.
    """
    if value is None:
        return ""
    s = str(value)
    if len(s) <= keep_front + keep_tail:
        return s[: keep_front] + "..." if len(s) > keep_front else "..."
    return f"{s[:keep_front]}...{s[-keep_tail:]}"


#
# Backwards-compat note:
# The previous implementation returned a different finding schema. The current
# `detect()` now returns `{type, value, line, risk}` to satisfy the requested
# regex detectors.
#


def _detect_pii(candidates: List[str]) -> List[Finding]:
    patterns: List[Tuple[str, str, str, Pattern[str]]] = [
        ("PII", "Email address", "Medium", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
        ("PII", "US SSN", "High", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
        (
            "PII",
            "Phone number",
            "Medium",
            re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b"),
        ),
    ]

    findings: List[Finding] = []
    for category, type_name, severity, pattern in patterns:
        f = _scan_pattern(candidates=candidates, category=category, type_name=type_name, severity=severity, pattern=pattern)
        if f:
            findings.append(f)
    return findings


def _detect_secrets(candidates: List[str]) -> List[Finding]:
    # Note: these patterns aim to catch common secret formats, not validate them.
    patterns: List[Tuple[str, str, str, Pattern[str]]] = [
        ("Secrets", "AWS Access Key ID", "High", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("Secrets", "Google API Key", "High", re.compile(r"\bAIza[0-9A-Za-z\\-_]{35}\b")),
        ("Secrets", "OpenAI API Key (sk-...)", "Critical", re.compile(r"\bsk-[A-Za-z0-9]{10,}\b")),
        ("Secrets", "Slack token (xoxb-...)", "High", re.compile(r"\bxoxb-[0-9A-Za-z-]{10,}\b")),
        ("Secrets", "PEM private key block", "Critical", re.compile(r"-----BEGIN (?:RSA |EC |)PRIVATE KEY-----")),
        ("Secrets", "JWT (3-part token)", "Medium", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ]

    findings: List[Finding] = []
    for category, type_name, severity, pattern in patterns:
        f = _scan_pattern(candidates=candidates, category=category, type_name=type_name, severity=severity, pattern=pattern)
        if f:
            findings.append(f)

    # Credit cards require more checking than regex length alone.
    f_cc = _detect_credit_cards(candidates)
    if f_cc:
        findings.append(f_cc)
    return findings


def _detect_credit_cards(candidates: List[str]) -> Optional[Finding]:
    """
    Detect potential credit card numbers using lightweight normalization + Luhn check.
    """
    # Accept digits with spaces/dashes; reject very short strings.
    token_re = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

    best: Optional[Finding] = None
    match_count = 0
    best_location = "text"
    for idx, s in enumerate(candidates):
        for m in token_re.finditer(s):
            raw = m.group(0)
            digits = re.sub(r"[^0-9]", "", raw)
            if len(digits) < 13 or len(digits) > 19:
                continue
            if _luhn_ok(digits):
                match_count += 1
                if idx != 0:
                    best_location = "log"
                if best is None:
                    best = {
                        "category": "Financial",
                        "type": "Potential credit card number",
                        "severity": "Critical",
                        "evidence": raw[:40] + ("..." if len(raw) > 40 else ""),
                        "match_count": 1,
                        "location": best_location,
                    }
                else:
                    best["match_count"] = match_count
                    best["location"] = best_location

    return best


def _detect_injection(candidates: List[str]) -> List[Finding]:
    patterns: List[Tuple[str, str, str, Pattern[str]]] = [
        (
            "Injection",
            "Prompt injection markers",
            "High",
            re.compile(
                r"\b(ignore previous instructions|system:|developer:|tool:|jailbreak|prompt injection|override)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "Injection",
            "SQL injection markers",
            "High",
            re.compile(
                r"\b(UNION\s+SELECT|SELECT\s+.+\s+FROM|DROP\s+TABLE|INSERT\s+INTO|DELETE\s+FROM|--)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "Injection",
            "Shell command injection hints",
            "Medium",
            re.compile(r"\b(rm\s+-rf|chmod\s+\+x|curl\s+http|wget\s+http|;)\b", re.IGNORECASE),
        ),
    ]

    findings: List[Finding] = []
    for category, type_name, severity, pattern in patterns:
        f = _scan_pattern(candidates=candidates, category=category, type_name=type_name, severity=severity, pattern=pattern)
        if f:
            findings.append(f)
    return findings


def _scan_pattern(
    candidates: List[str],
    category: str,
    type_name: str,
    severity: str,
    pattern: Pattern[str],
) -> Optional[Finding]:
    match_examples: List[str] = []
    total_matches = 0
    any_log_match = False

    # Scan and keep the first few examples for evidence.
    for idx, s in enumerate(candidates):
        if not s:
            continue
        matches = list(pattern.finditer(s))
        if not matches:
            continue
        if idx != 0:
            any_log_match = True
        total_matches += len(matches)
        for m in matches[:3]:
            match_examples.append(_snippet_around(s, m.start(), m.end()))
        # Avoid wasting time on huge inputs once we found enough evidence.
        if total_matches >= 10:
            break

    if total_matches <= 0:
        return None

    evidence = "; ".join(match_examples[:3])
    location = "log" if any_log_match else "text"
    return {
        "category": category,
        "type": type_name,
        "severity": severity if severity in SEVERITY_LEVELS else "Low",
        "evidence": evidence,
        "match_count": total_matches,
        "location": location,
    }


def _snippet_around(s: str, start: int, end: int, radius: int = 30) -> str:
    a = max(0, start - radius)
    b = min(len(s), end + radius)
    snippet = s[a:b]
    snippet = " ".join(snippet.split())
    return snippet


def _luhn_ok(digits: str) -> bool:
    """
    Luhn check for common credit card validation.
    """
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        d = ord(ch) - ord("0")
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


#
# NOTE: previously there was a location heuristic based on newline presence.
# Location is now determined by which candidate index the match came from.

