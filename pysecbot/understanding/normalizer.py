"""Normalize typos, slang, and stretched letters."""

import re
from typing import Dict


SLANG = {
    "sqli": "sql injection",
    "xss": "cross site scripting",
    "ssrf": "server side request forgery",
    "csrf": "cross site request forgery",
    "xsrf": "cross site request forgery",
    "xxe": "xml external entity",
    "rce": "remote code execution",
    "lfi": "path traversal",
    "idor": "insecure direct object reference",
    "jwt": "json web token",
    "iam": "identity access management",
    "imds": "instance metadata service",
    "k8s": "kubernetes",
    "tf": "terraform",
    "iac": "infrastructure as code",
    "privesc": "privilege escalation",
    "authn": "authentication",
    "authz": "authorization",
    "vuln": "vulnerable",
    "vulns": "vulnerabilities",
    "poc": "proof of concept",
}

TYPOS = {
    "injecton": "injection",
    "injction": "injection",
    "injetion": "injection",
    "vunerable": "vulnerable",
    "vulnerble": "vulnerable",
    "vulnerabilty": "vulnerability",
    "vulnerablity": "vulnerability",
    "deserialisation": "deserialization",
    "deserializaton": "deserialization",
    "privilige": "privilege",
    "priviledge": "privilege",
    "authentification": "authentication",
    "autentication": "authentication",
    "authorisation": "authorization",
    "travsersal": "traversal",
    "traversel": "traversal",
    "passowrd": "password",
    "secruity": "security",
    "securty": "security",
    "terrafom": "terraform",
    "kubernets": "kubernetes",
    "postgress": "postgres",
    "pyhton": "python",
    "javscript": "javascript",
    "snipet": "snippet",
    "snippt": "snippet",
    "remediaton": "remediation",
    "remidation": "remediation",
}

_STRETCH_RE = re.compile(r"(.)\1{2,}")
_SPACE_RE = re.compile(r"\s+")


def _collapse_stretch(word):
    # type: (str) -> str
    return _STRETCH_RE.sub(r"\1\1", word)


def normalize_token(token):
    # type: (str) -> str
    word = _collapse_stretch(token.lower())
    if word in TYPOS:
        word = TYPOS[word]
    if word in SLANG:
        return SLANG[word]
    return word


def normalize_text(text):
    # type: (str) -> str
    """Return a lowercase, typo-corrected, slang-expanded string."""
    if not text:
        return ""
    parts = []
    for raw in re.findall(r"[A-Za-z0-9_.:/-]+|[^A-Za-z0-9_.:/-]+", text):
        if re.match(r"[A-Za-z0-9_.:/-]+$", raw):
            parts.append(normalize_token(raw))
        else:
            parts.append(raw.lower())
    return _SPACE_RE.sub(" ", "".join(parts)).strip()


def slang_map():
    # type: () -> Dict[str, str]
    return dict(SLANG)
