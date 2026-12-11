# SecureScan AI

**Tagline:** *Website Security. Explained Visually.*

SecureScan AI is a real, non-destructive website security assessment and educational platform built with **Streamlit**, **LangChain**, **Google Gemini**, **Plotly**, **dnspython**, **BeautifulSoup**, **HTTPX**, **Pydantic**, and **ReportLab**.

## Key Features

- **Single-Command Runtime**: Runs entirely via `streamlit run app.py` with zero external databases or separate backend servers.
- **SSRF-Protected Scanner**: Strictly validates `http`/`https` URLs, restricts ports (`80, 443, 8080, 8443`), blocks localhost, private IPv4/IPv6, link-local, CGNAT, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), pins validated DNS IPs at TCP connect time to mitigate DNS rebinding, and revalidates every redirect hop.
- **12 Security Assessment Modules**:
  1. HTTPS & Mixed Content
  2. SSL/TLS Certificate & Protocol Support
  3. HTTP Security Headers (CSP, CSP Report-Only, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, COEP)
  4. Cookie Security (`Secure`, `HttpOnly`, `SameSite`, never storing raw cookie values)
  5. CORS Security (preflight `OPTIONS`, wildcard distinction, origin-reflection checks)
  6. DNS Security (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SPF`, `DMARC`, optional `DKIM`, `DNSSEC`)
  7. Information Disclosure
  8. Sensitive File Exposure (bounded safe checks, never saving/displaying secrets)
  9. HTTP Methods (`OPTIONS` `Allow`)
  10. API Security Indicators
  11. Authentication & Session Indicators
  12. Authorized Access Control Assessment & Web Configuration
- **Beginner & Expert Educational Modes**: Every finding provides a 15-point explanation covering what the control is, why it was introduced, how it works, live scanner evidence, expected vs. observed behavior, step-by-step fixes, and verification commands.
- **Google Gemini AI Advisor + Local Fallback**: Uses `langchain-google-genai` with Pydantic structured outputs and prompt-injection defenses; gracefully falls back to the local knowledge engine if `GEMINI_API_KEY` is unconfigured or quota-limited.
- **PDF & JSON Reports**: Generates clean, sanitized PDF and JSON reports directly in your session.

## Setup & Running (Virtual Environment)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
python -m pip install -r requirements.txt

# 3. Optional: Configure Gemini API Key
# Option A: .streamlit/secrets.toml -> GEMINI_API_KEY = "your-key"
# Option B: environment variable   -> $env:GEMINI_API_KEY = "your-key"

# 4. Run SecureScan AI
streamlit run app.py
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
