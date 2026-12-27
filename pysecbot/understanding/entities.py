"""Extract languages, frameworks, cloud services, and CWE identifiers."""

import re
from typing import Dict, List

from pysecbot.knowledge.cwes import CWES, resolve_cwe_id


LANGUAGES = {
    "python": "python",
    "py": "python",
    "javascript": "javascript",
    "js": "javascript",
    "typescript": "javascript",
    "ts": "javascript",
    "sql": "sql",
    "terraform": "terraform",
    "hcl": "terraform",
    "go": "go",
    "golang": "go",
    "java": "java",
    "ruby": "ruby",
    "php": "php",
}

FRAMEWORKS = {
    "fastapi": "fastapi",
    "flask": "flask",
    "django": "django",
    "express": "express",
    "rails": "rails",
    "spring": "spring",
    "react": "react",
    "nextjs": "nextjs",
    "next.js": "nextjs",
}

CLOUD_SERVICES = {
    "aws": "aws",
    "s3": "aws-s3",
    "iam": "aws-iam",
    "ec2": "aws-ec2",
    "lambda": "aws-lambda",
    "rds": "aws-rds",
    "kms": "aws-kms",
    "imds": "aws-imds",
    "gcp": "gcp",
    "gcs": "gcp-gcs",
    "gke": "gcp-gke",
    "azure": "azure",
    "kubernetes": "kubernetes",
    "k8s": "kubernetes",
    "eks": "aws-eks",
    "postgres": "postgres",
    "postgresql": "postgres",
    "mysql": "mysql",
    "redis": "redis",
}

_CWE_RE = re.compile(r"\bCWE[-\s]?(\d{1,4})\b", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def extract_entities(text, tokens=None):
    # type: (str, List[str]) -> Dict
    lowered = (text or "").lower()
    words = set(tokens or re.findall(r"[a-z0-9_.:-]+", lowered))
    languages = []
    frameworks = []
    services = []
    cwes = []

    for token in words:
        if token in LANGUAGES and LANGUAGES[token] not in languages:
            languages.append(LANGUAGES[token])
        if token in FRAMEWORKS and FRAMEWORKS[token] not in frameworks:
            frameworks.append(FRAMEWORKS[token])
        if token in CLOUD_SERVICES and CLOUD_SERVICES[token] not in services:
            services.append(CLOUD_SERVICES[token])

    for match in _CWE_RE.finditer(text or ""):
        cwe_id = "CWE-%s" % match.group(1)
        if cwe_id not in cwes:
            cwes.append(cwe_id)

    # Alias hits such as "sql injection" after normalization.
    for cwe_id, entry in CWES.items():
        names = [entry["name"].lower()] + [alias.lower() for alias in entry["aliases"]]
        for name in names:
            if name and name in lowered and cwe_id not in cwes:
                # Avoid matching short aliases inside unrelated words.
                if len(name) <= 3:
                    if re.search(r"\b%s\b" % re.escape(name), lowered):
                        cwes.append(cwe_id)
                else:
                    cwes.append(cwe_id)
                break

    mentioned_cves = _CVE_RE.findall(text or "")
    return {
        "languages": languages,
        "frameworks": frameworks,
        "services": services,
        "cwes": cwes,
        "cves_mentioned": mentioned_cves,
    }


def first_cwe(entities):
    # type: (Dict) -> str
    cwes = entities.get("cwes") or []
    if cwes:
        resolved = resolve_cwe_id(cwes[0])
        return resolved or cwes[0]
    return ""
