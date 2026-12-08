"""What ShareSecrets looks for: sensitive file names and secrets inside text files."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class NameRule:
    id: str
    severity: str
    title: str
    pattern: re.Pattern


@dataclass(frozen=True)
class ContentRule:
    id: str
    severity: str
    title: str
    pattern: re.Pattern
    group: int = 0  # the secret's capture group (masked in output)


def _n(rx: str) -> re.Pattern:
    return re.compile(rx, re.I)


NAME_RULES = [
    NameRule("ntds-dit", "critical", "Active Directory database (ntds.dit): every domain password hash", _n(r"(^|[\\/])ntds\.dit$")),
    NameRule("registry-hive", "critical", "Registry hive copy (SAM / SYSTEM / SECURITY): local password hashes, LSA secrets",
             _n(r"(^|[\\/])(sam|system|security)(\.(save|bak|hiv|hive|old))?$")),
    NameRule("vm-disk", "high", "Virtual machine disk: offline access to the whole system, hashes included", _n(r"\.(vmdk|vhdx?|qcow2|vdi|ova)$")),
    NameRule("password-vault", "high", "Password manager database (crackable offline)", _n(r"\.(kdbx?|psafe3|1pif|opvault|agilekeychain|bitwarden.*\.json)$")),
    NameRule("private-key", "high", "Private key or certificate store", _n(r"(^|[\\/])(id_(rsa|dsa|ecdsa|ed25519)|.*\.(pem|key|ppk|pfx|p12|jks|keystore|asc|gpg))$")),
    NameRule("kerberos-ticket", "high", "Kerberos keytab / ticket", _n(r"\.(keytab|kirbi|ccache)$")),
    NameRule("unattend", "high", "Windows unattended-setup file (often holds the local administrator password)",
             _n(r"(^|[\\/])(unattend(ed)?|autounattend|sysprep)\.(xml|inf)$")),
    NameRule("credentials-file", "medium", "File named like a credential list",
             _n(r"(^|[\\/])[^\\/]*(passw(or)?d|passwords?|credential|creds|secret|kennwort|sifre|şifre|parola)[^\\/]*\.(txt|xlsx?|docx?|csv|ini|conf|cfg|json|xml|one|rtf)$")),
    NameRule("remote-access-config", "medium", "Saved remote-access connection (RDP / VPN / WinSCP / PuTTY / FileZilla)",
             _n(r"\.(rdp|ovpn|rdg)$|(^|[\\/])(winscp\.ini|sitemanager\.xml|recentservers\.xml|putty.*\.reg|confcons\.xml)$")),
    NameRule("database-backup", "medium", "Database backup / dump", _n(r"\.(bak|sql|dump|mdf|ldf|sqlite3?|db)$")),
    NameRule("env-file", "medium", "Application environment / config file with secrets", _n(r"(^|[\\/])(\.env(\..+)?|wp-config\.php|config\.php|settings\.py|appsettings(\..+)?\.json|application\.(properties|ya?ml)|\.git-credentials|\.npmrc|\.pypirc|\.netrc|\.pgpass|my\.cnf)$")),
    NameRule("shadow-file", "critical", "Unix password hashes", _n(r"(^|[\\/])(shadow|passwd\.bak|shadow\.bak)$")),
]

CONTENT_RULES = [
    ContentRule("private-key-block", "high", "Private key block", re.compile(r"-----BEGIN ((RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY( BLOCK)?-----")),
    ContentRule("gpp-cpassword", "critical", "Group Policy Preferences cpassword (decryptable, MS14-025)", re.compile(r'cpassword="([^"]{4,})"'), 1),
    ContentRule("unattend-password", "high", "Password in unattend / sysprep XML",
                re.compile(r"<(?:AdministratorPassword|Password)>\s*<Value>([^<]{2,})</Value>", re.I), 1),
    ContentRule("connection-string-password", "high", "Password in a connection string",
                re.compile(r"(?:Password|Pwd)\s*=\s*([^;\"'<>\s]{3,})", re.I), 1),
    ContentRule("net-use-password", "high", "Password on a 'net use' / 'runas' command line",
                re.compile(r"net\s+use\s+\S+.*?/user:\s*\S+\s+(?!/)([^\s/]{3,})", re.I), 1),
    ContentRule("securestring-plaintext", "high", "Plain-text password converted to SecureString",
                re.compile(r"ConvertTo-SecureString\s+(?:-String\s+)?['\"]([^'\"]{3,})['\"]\s+-AsPlainText", re.I), 1),
    ContentRule("aws-access-key", "high", "AWS access key id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    ContentRule("aws-secret-key", "high", "AWS secret access key",
                re.compile(r"aws_?secret_?(?:access_?)?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})\b", re.I), 1),
    ContentRule("github-token", "high", "GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), 1),
    ContentRule("slack-token", "high", "Slack token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"), 1),
    ContentRule("azure-storage-key", "high", "Azure storage account key", re.compile(r"AccountKey=([A-Za-z0-9+/=]{60,})"), 1),
    ContentRule("password-assignment", "medium", "Password assigned in a script or config file",
                re.compile(r"(?<![a-zA-Z0-9-])(?:password|passwd|pwd|pass|kennwort|sifre|parola|secret)\s*[:=]\s*['\"]?([^\s'\";,<>]{4,})", re.I), 1),
    ContentRule("url-credentials", "medium", "Credentials embedded in a URL",
                re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://([^\s:/@'\"]{1,64}:[^\s@/'\"]{3,})@[\w.-]+", re.I), 1),
]

TEXT_EXT = {".txt", ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".js", ".config", ".xml", ".ini", ".inf", ".conf", ".cfg",
            ".yml", ".yaml", ".json", ".properties", ".env", ".sql", ".php", ".asp", ".aspx", ".jsp", ".sh", ".py", ".rb", ".pl",
            ".reg", ".rdp", ".ovpn", ".kix", ".au3", ".cs", ".java", ".tf", ".tfvars", ".md", ".log", ".csv", ".htaccess", ".pem",
            ".key", ".cnf", ".toml", ".gradle", ".settings", ""}

# Values that look like an assignment but are not secrets.
_FALSE = re.compile(r"^(\$|%|\{|\[|<|true$|false$|null$|none$|yes$|no$|required$|optional$|string$|password$|\*+$|x+$|changeme$|\.\.\.)", re.I)


def mask(secret: str) -> str:
    if len(secret) <= 4:
        return "*" * len(secret)
    return secret[:2] + "*" * min(len(secret) - 3, 12) + secret[-1:]


def scan_name(path: str) -> list:
    return [r for r in NAME_RULES if r.pattern.search(path)]


def is_text_candidate(path: str) -> bool:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.startswith(".") and "." not in name[1:]:
        return True
    ext = "." + name.rsplit(".", 1)[1] if "." in name else ""
    return ext in TEXT_EXT


def decode(data: bytes) -> Optional[str]:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    sample = data[:4096]
    if len(sample) > 16 and sample.count(b"\x00") > len(sample) // 4 and sample[1::2].count(b"\x00") > len(sample) // 3:
        return data.decode("utf-16-le", "replace")  # UTF-16 without BOM
    control = sum(1 for b in sample if b < 32 and b not in (9, 10, 13))
    if sample and control > len(sample) // 20:
        return None  # binary
    return data.decode("utf-8", "replace")


def scan_text(text: str, show: bool = False, limit: int = 20) -> list[dict]:
    hits = []
    seen = set()
    for rule in CONTENT_RULES:
        for m in rule.pattern.finditer(text):
            secret = m.group(rule.group) if rule.group else ""
            if rule.group and _FALSE.match(secret):
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            if (line_no, rule.id) in seen:
                continue
            seen.add((line_no, rule.id))
            line = text[text.rfind("\n", 0, m.start()) + 1:text.find("\n", m.end()) if text.find("\n", m.end()) >= 0 else len(text)].strip()
            if secret and not show:
                line = line.replace(secret, mask(secret))
            hits.append({"rule": rule.id, "severity": rule.severity, "title": rule.title, "line": line_no,
                         "context": line[:200], "secret": secret if show else mask(secret) if secret else "",
                         "severity_rank": 0 if rule.id in ("password-assignment", "url-credentials") else 1})
            if len(hits) >= limit:
                return hits
    # A generic password assignment on a line already matched by a specific rule is noise.
    specific = {h["line"] for h in hits if h["severity_rank"]}
    return [h for h in hits if h["severity_rank"] or h["line"] not in specific]
