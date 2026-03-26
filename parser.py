"""
Input parsing and normalization.

This module converts incoming API payloads into a normalized internal representation
used by detector, log analyzer, and risk engine.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple


class InputValidationError(ValueError):
    """Raised when the input payload is invalid or incomplete."""


_MAX_TEXT_BYTES = 256 * 1024  # 256 KB guardrail for processing time


def parse_input(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parse and normalize the incoming request payload.

    Supported payload forms:
    - {"input_type": "text"|"auto", "data": "<string>"}
    - {"input_type": "log"|"auto", "data": ["line1", "line2", ...]}
    - For "auto", if `data` is a list => log; if string => text.
    """
    if "data" not in payload:
        raise InputValidationError("Missing required field: 'data'")

    input_type = payload.get("input_type", "auto")
    if not isinstance(input_type, str):
        raise InputValidationError("'input_type' must be a string")
    input_type = input_type.lower().strip()

    data = payload["data"]
    if input_type not in {"text", "log", "auto"}:
        raise InputValidationError("Invalid 'input_type'. Use 'text', 'log', or 'auto'.")

    # Optional context forwarded through the pipeline for future upgrades.
    context = payload.get("context", {}) or {}
    if not isinstance(context, dict):
        raise InputValidationError("'context' must be an object if provided")

    if input_type == "auto":
        if isinstance(data, list):
            input_type = "log"
        else:
            input_type = "text"

    text, log_lines = _normalize_data(input_type=input_type, data=data)
    meta = {
        "input_type": input_type,
        "text_length": len(text),
        "log_line_count": len(log_lines),
        "context": context,
    }
    return {"text": text, "log_lines": log_lines, "meta": meta}


def parse_log(content: str) -> List[Dict[str, Any]]:
    """
    Split a log blob into numbered lines.

    Args:
        content: The raw log string.

    Returns:
        A list of dicts:
        [
          {"line": 1, "text": "..."},
          {"line": 2, "text": "..."},
          ...
        ]

    Notes on efficiency:
        This function iterates line-by-line via `io.StringIO` to avoid creating
        an intermediate list from `str.splitlines()` for very large logs.
        The returned value is still a list, so callers should avoid sending
        unreasonably large logs.
    """
    if content is None:
        raise InputValidationError("Missing required log content.")
    if not isinstance(content, str):
        raise InputValidationError("'content' must be a string.")

    # Remove non-printable control chars (except standard newline handled by rstrip).
    control_re = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F]")

    out: List[Dict[str, Any]] = []
    reader = io.StringIO(content)
    for line_no, raw_line in enumerate(reader, start=1):
        # Keep leading/trailing spaces except newline characters.
        text = raw_line.rstrip("\r\n")
        # Sanitize control characters that may break downstream processing.
        text = control_re.sub("", text)
        out.append({"line": line_no, "text": text})
    return out


def _normalize_data(input_type: str, data: Any) -> Tuple[str, List[str]]:
    if input_type == "text":
        if not isinstance(data, str):
            raise InputValidationError("For 'text', 'data' must be a string.")
        text = _guard_and_sanitize_text(data)
        return text, []

    if input_type == "log":
        if isinstance(data, str):
            # Allow passing a full log blob as string.
            lines = _split_lines(data)
        elif isinstance(data, list):
            lines = _validate_log_lines(data)
        else:
            raise InputValidationError("For 'log', 'data' must be a string or an array of lines.")

        # Join back into text for consistent pattern detection.
        lines = [ln for ln in lines if ln is not None]
        text = "\n".join(lines)
        text = _guard_and_sanitize_text(text)
        return text, lines

    raise InputValidationError("Unsupported input_type after normalization.")


def _guard_and_sanitize_text(text: str) -> str:
    # Prevent runaway payloads.
    if len(text.encode("utf-8", errors="ignore")) > _MAX_TEXT_BYTES:
        raise InputValidationError(f"Input text exceeds {_MAX_TEXT_BYTES} bytes.")

    # Normalize line endings.
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    # Avoid control characters in output/logging.
    text = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "", text)
    return text


def _split_lines(blob: str) -> List[str]:
    blob = _guard_and_sanitize_text(blob)
    lines = blob.split("\n")
    # Keep original lines but trim whitespace slightly.
    return [ln.strip() for ln in lines if ln.strip()]


def _validate_log_lines(lines: List[Any]) -> List[str]:
    if len(lines) == 0:
        return []
    out: List[str] = []
    for idx, item in enumerate(lines):
        if not isinstance(item, str):
            raise InputValidationError(f"Log line at index {idx} is not a string.")
        if item.strip():
            out.append(item)
    return out


def extract_candidate_strings(parsed: Dict[str, Any]) -> List[str]:
    """
    Helper for downstream detectors.

    Returns a list of strings to scan (main text + a limited number of log lines).
    """
    text = parsed.get("text", "") or ""
    log_lines = parsed.get("log_lines", []) or []
    candidates = [text]

    # If there are many log lines, scan the first N and last N for breadth.
    N = 300
    if log_lines and len(log_lines) > 2 * N:
        candidates.extend(log_lines[:N])
        candidates.extend(log_lines[-N:])
    else:
        candidates.extend(log_lines)

    return candidates

