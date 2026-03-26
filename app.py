"""
AI Secure Data Intelligence Platform - Flask API entrypoint.

This module wires together the pipeline:
1) parse input (parser.py)
2) detect sensitive or risky patterns (detector.py)
3) analyze logs for anomalies (log_analyzer.py)
4) compute a risk score + reasons (risk_engine.py)
5) generate human-friendly recommendations (ai_engine.py)
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

import ai_engine
import detector
import log_analyzer
import parser
import risk_engine


logger = logging.getLogger("ai-secure-data-intel")


def create_app() -> Flask:
    app = Flask(__name__)

    # Basic hardening for JSON responses.
    app.config["JSON_SORT_KEYS"] = False

    # Serve the simple frontend at GET `/`.
    base_dir = Path(__file__).resolve().parent
    static_dir = base_dir / "static"
    @app.get("/")
    def index() -> Any:
        root_index = base_dir / "index.html"
        if root_index.exists():
            return send_from_directory(str(base_dir), "index.html")
        if static_dir.exists():
            return send_from_directory(str(static_dir), "index.html")
        return jsonify({"error": "Frontend index.html not found"}), 500

    @app.get("/health")
    def health() -> Any:
        return jsonify({"status": "ok", "ts": _now_iso()})

    @app.post("/analyze")
    def analyze() -> Any:
        """
        Analyze input content and return a final consolidated response.

        Expected request JSON:
        {
          "input_type": "text | file | log",
          "content": "...",
          "options": {
            "mask": true,
            "block_high_risk": true,
            "log_analysis": true
          }
        }
        """
        payload = request.get_json(force=True, silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body must be an object"}), 400

        input_type = payload.get("input_type")
        content = payload.get("content")
        options = payload.get("options", {}) or {}

        if input_type not in {"text", "file", "log"}:
            return jsonify({"error": "Invalid or missing 'input_type'"}), 400
        if content is None:
            return jsonify({"error": "Missing required field: 'content'"}), 400
        if not isinstance(options, dict):
            return jsonify({"error": "'options' must be an object"}), 400

        mask = bool(options.get("mask", False))
        block_high_risk = bool(options.get("block_high_risk", False))
        log_analysis = bool(options.get("log_analysis", True))

        # 1) Receive input
        # 2) Parse logs (always parse content into numbered lines).
        parsed_logs = parser.parse_log(content)
        parsed = {
            "text": content,
            "log_lines": [item.get("text", "") for item in parsed_logs],
            "meta": {"input_type": input_type},
        }

        # 3) Run detection
        findings = detector.detect(parsed)

        # 4) Run log analyzer
        log_summary = log_analyzer.analyze(parsed) if log_analysis else {"stack_trace_count": 0}
        log_findings = log_analyzer.analyze_logs(parsed_logs) if log_analysis else []

        # 5) Calculate risk
        risk = risk_engine.assess_risk(parsed=parsed, findings=findings, log_summary=log_summary)

        # 6) Generate AI insights (Gemini with safe fallback)
        # Requirement: call with (findings, content) and use Gemini summary as `summary`.
        try:
            ai_out = ai_engine.generate_ai_insights(findings, raw_logs=content)
        except Exception:
            ai_out = {}

        insights = ai_out.get("insights", []) if isinstance(ai_out, dict) else []
        source = ai_out.get("source", "fallback") if isinstance(ai_out, dict) else "fallback"

        if mask:
            findings = _mask_findings(findings)

        fallback_summary = f"Analysis complete. Risk level: {risk.get('risk_level')} ({risk.get('risk_score')}/100)."
        summary = ai_out.get("summary") if isinstance(ai_out, dict) else None
        if not summary:
            summary = fallback_summary

        response = {
            "summary": summary,
            "findings": findings,
            "risk_score": risk.get("risk_score", 0),
            "risk_level": risk.get("risk_level", "low"),
            "insights": insights,
            "source": source,
        }

        if block_high_risk and str(response["risk_level"]).lower() in {"high", "critical"}:
            return jsonify(response), 403

        return jsonify(response), 200

    @app.post("/api/v1/intelligence")
    def intelligence() -> Any:
        """
        Accepts JSON input and returns intelligence + risk assessment.

        Expected request shape:
        {
          "input_type": "text" | "log" | "auto" (optional, defaults to "auto"),
          "data": "string" | ["line1", "line2", ...],
          "context": { ... } (optional)
        }
        """

        # Keep the service safe from oversized payloads.
        # Flask's limit is typically configured at the reverse proxy, but we add a guardrail here.
        max_bytes = 512 * 1024  # 512 KB
        raw_len = request.content_length or 0
        if raw_len > max_bytes:
            return (
                jsonify(
                    {
                        "error": "Payload too large",
                        "max_bytes": max_bytes,
                        "received_bytes": raw_len,
                    }
                ),
                413,
            )

        try:
            payload = request.get_json(force=True, silent=False)
        except Exception:
            return jsonify({"error": "Invalid JSON body"}), 400

        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body must be an object"}), 400

        try:
            parsed = parser.parse_input(payload)

            findings = detector.detect(parsed)
            log_summary = log_analyzer.analyze(parsed)

            risk_report = risk_engine.assess_risk(
                parsed=parsed,
                findings=findings,
                log_summary=log_summary,
            )

            ai_out = ai_engine.generate_ai_insights(findings=findings, raw_logs=parsed.get("text", ""))
            recommendations = {
                "risk_level": risk_report.get("risk_level", "low"),
                "next_action": "Review simulated AI insights and prioritize remediation.",
                "recommendations": ai_out.get("insights", []),
                "source": ai_out.get("source", "simulated-ai"),
            }

            response: Dict[str, Any] = {
                "request_ts": _now_iso(),
                "risk_report": risk_report,
                "findings": findings,
                "log_summary": log_summary,
                "recommendations": recommendations,
            }
            return jsonify(response), 200
        except parser.InputValidationError as e:
            return jsonify({"error": str(e)}), 400
        except Exception:
            logger.exception("Unhandled error during /api/v1/intelligence")
            return jsonify({"error": "Internal server error"}), 500

    # Configure basic logging if the host app did not.
    if not logger.handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s - %(message)s",
        )

    return app


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _mask_findings(findings: list[dict]) -> list[dict]:
    """
    Optional masking of sensitive values in the outgoing response.

    detector already redacts secrets (api_key/password/token). This function
    additionally masks email and phone values when `options.mask=true`.

    Masking rules requested:
      - Email -> `a***@gmail.com` (mask local-part, preserve domain)
      - API key -> `sk-****`
      - Password -> `****`
    """
    out: list[dict] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        f = dict(f)  # shallow copy
        f_type = str(f.get("type", "")).lower()
        value = f.get("value")
        if not isinstance(value, str):
            out.append(f)
            continue

        if f_type == "email":
            # Preserve domain, mask local-part to first char + "***".
            if "@" in value:
                local, domain = value.split("@", 1)
                local = local or ""
                f["value"] = f"{local[:1] if local else '*'}***@{domain}"
            else:
                f["value"] = "***@***"
        elif f_type == "api_key":
            # Always return canonical masked format.
            f["value"] = "sk-****"
        elif f_type == "password":
            f["value"] = "****"
        elif f_type == "phone":
            # Not explicitly requested, but keep phone masked to reduce exposure.
            digits = "".join(ch for ch in value if ch.isdigit())
            if len(digits) > 4:
                f["value"] = "*" * (len(digits) - 4) + digits[-4:]
            else:
                f["value"] = "***"

        out.append(f)
    return out


if __name__ == "__main__":
    # Run with: python app.py
    #
    # Tip: install dependencies with `pip install Flask`
    #
    # In production, use a WSGI server like `gunicorn`.
    # Startup debug (Gemini integration).
    gemini_key = os.getenv("GEMINI_API_KEY")
    debug_key = None
    if gemini_key:
        debug_key = gemini_key[:6] + "..." if len(gemini_key) > 6 else gemini_key
    print("APP START - GEMINI KEY:", debug_key)

    app = create_app()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

# To run on Mac:
# export GEMINI_API_KEY="your_key"
# PORT=5001 python3 app.py

