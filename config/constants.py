"""Core constants, enums, weights, and safe scanning boundaries for SecureScan AI."""

from enum import Enum


APP_NAME = "SecureScan AI"
APP_TAGLINE = "Website Security. Explained Visually."
APP_VERSION = "1.0.0"


class ScanMode(str, Enum):
    PASSIVE = "Passive Assessment"
    SAFE_ACTIVE = "Safe Active Assessment"
    AUTHORIZED_ADVANCED = "Authorized Advanced Assessment"


class FindingStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    NOT_TESTED = "NOT_TESTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Category(str, Enum):
    HTTPS_TLS = "HTTPS/TLS"
    SECURITY_HEADERS = "Security Headers"
    COOKIES = "Cookies"
    CORS = "CORS"
    DNS = "DNS"
    INFO_DISCLOSURE = "Information Disclosure"
    SENSITIVE_FILES = "Sensitive File Exposure"
    HTTP_METHODS = "HTTP Methods"
    API_SECURITY = "API Security"
    AUTH_SESSION = "Authentication/Session"
    ACCESS_CONTROL = "Access Control"
    WEB_CONFIG = "Web Configuration"


# Exact deterministic weights summing to 100
CATEGORY_WEIGHTS: dict[str, int] = {
    Category.HTTPS_TLS.value: 15,
    Category.SECURITY_HEADERS.value: 15,
    Category.COOKIES.value: 10,
    Category.CORS.value: 8,
    Category.DNS.value: 8,
    Category.INFO_DISCLOSURE.value: 8,
    Category.SENSITIVE_FILES.value: 10,
    Category.HTTP_METHODS.value: 5,
    Category.API_SECURITY.value: 8,
    Category.AUTH_SESSION.value: 7,
    Category.ACCESS_CONTROL.value: 3,
    Category.WEB_CONFIG.value: 3,
}

# Security Health Map layers
HEALTH_MAP_LAYERS: dict[str, list[str]] = {
    "Browser": [Category.SECURITY_HEADERS.value, Category.COOKIES.value, Category.CORS.value],
    "Connection": [Category.HTTPS_TLS.value],
    "Server": [Category.INFO_DISCLOSURE.value, Category.HTTP_METHODS.value, Category.WEB_CONFIG.value],
    "Authentication": [Category.AUTH_SESSION.value, Category.ACCESS_CONTROL.value],
    "API": [Category.API_SECURITY.value, Category.CORS.value, Category.HTTP_METHODS.value],
    "DNS": [Category.DNS.value],
    "Data Exposure": [Category.SENSITIVE_FILES.value, Category.INFO_DISCLOSURE.value],
}

# Color palette (Dark Cybersecurity Theme)
COLORS = {
    "bg_primary": "#070B14",
    "bg_secondary": "#0E1628",
    "bg_card": "#131D33",
    "border": "#1E2D4A",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "accent_blue": "#3B82F6",
    "accent_cyan": "#06B6D4",
    "accent_purple": "#8B5CF6",
    "pass": "#10B981",
    "critical": "#EF4444",
    "high": "#F97316",
    "medium": "#F59E0B",
    "low": "#38BDF8",
    "info": "#64748B",
    "muted": "#475569",
}

SEVERITY_COLORS = {
    Severity.CRITICAL.value: COLORS["critical"],
    Severity.HIGH.value: COLORS["high"],
    Severity.MEDIUM.value: COLORS["medium"],
    Severity.LOW.value: COLORS["low"],
    Severity.INFO.value: COLORS["info"],
}

STATUS_COLORS = {
    FindingStatus.PASS.value: COLORS["pass"],
    FindingStatus.FAIL.value: COLORS["critical"],
    FindingStatus.WARNING.value: COLORS["medium"],
    FindingStatus.NOT_TESTED.value: COLORS["info"],
    FindingStatus.NOT_APPLICABLE.value: COLORS["muted"],
    FindingStatus.ERROR.value: COLORS["high"],
}

# Network & SSRF Security Limits
ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_TLS_TIMEOUT_SECONDS = 8.0
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB cap per HTTP body
MAX_CONCURRENT_CHECKS = 4

# Cloud metadata & blocked hostnames
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}

# Restricted safe paths for sensitive file exposure checks (no arbitrary crawling)
SAFE_SENSITIVE_PATHS = [
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/config.json",
    "/config.yml",
    "/backup.zip",
    "/backup.sql",
    "/phpinfo.php",
    "/server-status",
    "/debug",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/.well-known/security.txt",
    "/robots.txt",
]

# Discoverable public API documentation paths (Safe Active / Passive discovery)
SAFE_API_DOC_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/docs",
    "/redoc",
    "/graphql",
    "/api",
    "/api/v1",
]

# Default Gemini model options
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
RECOMMENDED_GEMINI_MODELS = [
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-2.0-flash",
    "gemini-1.5-flash",
    "gemini-1.5-pro",
]

PAGES = [
    "Overview",
    "New Website Scan",
    "Security Assessment",
    "Vulnerability Explorer",
    "AI Security Advisor",
    "Security Learning Center",
    "Remediation Roadmap",
    "Scan Report",
    "Settings",
]
