"""Structured curriculum content for the Security Learning Center page."""

from __future__ import annotations

from knowledge.remediation import ALL_KNOWLEDGE

LEARNING_TOPICS: list[dict] = [
    {
        "slug": "https_tls",
        "title": "1. HTTPS, TLS Certificates & Encryption in Transit",
        "level": "Foundation",
        "summary": "Understand how HTTPS protects user traffic, how digital certificates prove server identity, and why HTTP redirects + HSTS close downgrade gaps.",
        "knowledge_ids": ["https_availability", "http_to_https_redirect", "https_mixed_content", "tls_cert_validity", "tls_cert_expiry", "tls_protocol_version"],
    },
    {
        "slug": "security_headers",
        "title": "2. HTTP Security Headers (CSP, HSTS, SRI, Framing & Isolation)",
        "level": "Core Defense",
        "summary": "Learn how response headers and Subresource Integrity (SRI) instruct browsers to block XSS, clickjacking, MIME-sniffing, CDN tampering, and cross-origin leaks.",
        "knowledge_ids": ["hdr_csp", "hdr_csp_report_only", "hdr_hsts", "hdr_xfo", "hdr_xcto", "hdr_referrer_policy", "hdr_permissions_policy", "hdr_coop", "hdr_corp", "hdr_coep", "hdr_xpcdp", "sri_missing"],
    },
    {
        "slug": "cookies_sessions",
        "title": "3. Cookie, Session & CSRF Security",
        "level": "Authentication",
        "summary": "Master Secure, HttpOnly, SameSite cookie attributes and anti-CSRF tokens to prevent session hijacking and Cross-Site Request Forgery.",
        "knowledge_ids": ["cookie_security", "cookie_secure_flag", "cookie_httponly_flag", "cookie_samesite_attr", "csrf_forms"],
    },
    {
        "slug": "cors_sop",
        "title": "4. CORS & Same-Origin Policy",
        "level": "Browser & API",
        "summary": "Demystify how browsers isolate origins, when wildcard '*' is safe vs dangerous, and why reflecting arbitrary origins with credentials is risky.",
        "knowledge_ids": ["cors_policy"],
    },
    {
        "slug": "dns_email",
        "title": "5. DNS Security & Email Anti-Spoofing (SPF, DMARC, DKIM, CAA, DNSSEC)",
        "level": "Infrastructure",
        "summary": "Protect your domain against phishing spoofing, unauthorized CAs, and DNS tampering using SPF, DMARC, DKIM, CAA, and DNSSEC.",
        "knowledge_ids": ["dns_records_overview", "dns_spf", "dns_dmarc", "dns_dkim", "dns_caa", "dns_dnssec"],
    },
    {
        "slug": "exposure_disclosure",
        "title": "6. Information Disclosure, Sensitive Files & Web Configuration",
        "level": "Server Hygiene",
        "summary": "Distinguish benign server banners from dangerous stack traces, exposed .env/.git files, robots.txt hints, curl wire checks, and debug modes.",
        "knowledge_ids": ["info_tech_headers", "info_verbose_errors", "file_sensitive_exposure", "file_robots_txt", "file_security_txt", "curl_wire_headers", "web_directory_listing", "web_debug_default", "web_cache_control", "tabnabbing_rel"],
    },
    {
        "slug": "api_authz",
        "title": "7. API Security, SSRF Surfaces, HTTP Methods & Access Control",
        "level": "Advanced AppSec",
        "summary": "Explore OWASP API Security concepts including inventory management, rate limiting, SSRF/open-redirect allowlists, BOLA/BFLA authorization boundaries, and login hygiene.",
        "knowledge_ids": ["http_methods", "api_security", "api_rate_limit", "ssrf_url_params", "api_authz", "auth_security", "access_control"],
    },
]


def get_topic_entries(knowledge_ids: list[str]) -> list[tuple[str, dict]]:
    """Return ordered (id, knowledge_entry) pairs for a learning topic."""
    return [(kid, ALL_KNOWLEDGE[kid]) for kid in knowledge_ids if kid in ALL_KNOWLEDGE]
