# 🚀 AI-powered log security analyzer that detects sensitive data, risks, and anomalies in real-time.

> **Secure your logs before they become your breach surface.**

---

## 🌍 Problem Statement
Modern applications generate massive logs for debugging and monitoring.  
The problem: these logs often contain sensitive data (passwords, API keys, internal traces, failed auth events) that can be exploited if exposed.

This creates a real-world security risk:
- credential theft
- unauthorized access
- information leakage
- delayed incident response

---

## 💡 Solution
**AI Secure Data Intelligence Platform** analyzes logs end-to-end and produces security-focused, AI-like insights in seconds.

It detects exposed secrets, highlights suspicious behavior, scores risk severity, and presents findings in a clean UI built for quick triage.

---

## 🔥 Key Highlights
- ⚡ Real-time log analysis
- 🛡️ Sensitive data detection
- 📈 Risk scoring system
- 🧠 AI-like intelligent insights
- 🎨 Clean UI with visualization

---

## 🧠 How It Works (Detailed Flow)
Pipeline:

`Input -> Parser -> Detection -> Log Analyzer -> Risk Engine -> Insights`

Step-by-step:
1. **Input**: User pastes logs or uploads `.log/.txt` files.
2. **Parser** (`parser.py`): Splits logs into normalized, line-numbered structure.
3. **Detection** (`detector.py`): Finds emails, passwords, API keys, tokens, and risky patterns.
4. **Log Analyzer** (`log_analyzer.py`): Detects anomalies (errors, stack traces, repeated login failures).
5. **Risk Engine** (`risk_engine.py`): Converts findings into `risk_score` and `risk_level`.
6. **Insights** (`ai_engine.py`): Generates professional simulated-AI security insights.
7. **Response**: API returns structured output for UI and automation.

---

## 📸 Screenshots
### UI Screenshot
![UI Screenshot](./assets/ui-screenshot-placeholder.png)

### Analysis Output
![Analysis Output](./assets/analysis-output-placeholder.png)

---

## 🧪 Sample Input & Output
### Sample Input
```log
2026-03-10 INFO User login
email=admin@gmail.com
password=admin123
api_key=sk-prod-xyz
ERROR NullPointerException at service.java:45
login failed
login failed
```

### Expected Output (Example)
```json
{
  "summary": "Security assessment indicates actionable exposure signals in application telemetry...",
  "findings": [
    { "line": 2, "type": "email", "risk": "low", "value": "a***@gmail.com" },
    { "line": 3, "type": "password", "risk": "critical", "value": "****" },
    { "line": 4, "type": "api_key", "risk": "critical", "value": "sk-****" }
  ],
  "risk_score": 100,
  "risk_level": "critical",
  "insights": [
    "Critical vulnerability: Plaintext password detected in logs. This can lead to account compromise.",
    "High risk: API key exposure detected. This may allow unauthorized system access.",
    "Suspicious activity: Multiple failed login attempts detected, possible brute-force attack."
  ],
  "source": "simulated-ai"
}
```

---

## ⚙️ Setup Instructions (Mac)
### Prerequisites
- Python 3.x
- `venv` (built into Python)

### Run
```bash
# 1) Clone and open project
git clone <your-repo-url>
cd ai-secure-platform

# 2) Create virtual environment
python3 -m venv venv

# 3) Activate environment
source venv/bin/activate

# 4) Install dependencies
pip3 install flask

# 5) Start app
PORT=5001 python3 app.py
```

Open: `http://127.0.0.1:5001`

---

## 📦 Project Structure
- `app.py` - Flask app, API routes, orchestration, static serving.
- `parser.py` - Input normalization, line parsing, validation helpers.
- `detector.py` - Sensitive pattern detection (credentials/PII/tokens).
- `log_analyzer.py` - Log anomaly analysis (errors, stack traces, suspicious activity).
- `risk_engine.py` - Risk scoring + level classification.
- `ai_engine.py` - Simulated AI insights generation for security analysis.

---

## 🚀 Future Improvements
- Integrate real AI providers (Gemini/OpenAI) behind a feature flag
- Add real-time log streaming (WebSocket/event-driven pipeline)
- Introduce advanced anomaly detection and behavior baselining

---

## 🏆 Why This Project Stands Out
- **Security + AI mindset**: focuses on practical log-security threats with intelligent insights.
- **Modular architecture**: clear separation of parser, detector, analyzer, risk, and insight layers.
- **Production-ready thinking**: masking, scoring, fallback-safe logic, API-first design, and UI-driven triage.

---

## 🤝 License / Usage
Built for learning, demos, and hackathons. Extend freely for enterprise-grade SOC workflows.
