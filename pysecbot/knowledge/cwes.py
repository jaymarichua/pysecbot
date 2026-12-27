"""CWE catalog used by lookup, triage, and remediation modules."""

from typing import Dict, Iterable, List, Optional


CWES = {
    "CWE-22": {
        "id": "CWE-22",
        "name": "Path Traversal",
        "aliases": [
            "path traversal",
            "directory traversal",
            "lfi",
            "local file inclusion",
            "dot dot slash",
        ],
        "summary": (
            "The application builds a filesystem path from untrusted input and "
            "does not confine the result to an intended directory. Sequences "
            "such as ../ escape the directory and read or write other files."
        ),
        "impact": "Attackers read secrets, source, or configuration, or overwrite files.",
        "remediation": (
            "Resolve the path, then require that it stays under an allow-listed "
            "base directory. Reject absolute paths and parent-directory segments. "
            "Do not pass raw user input to open()."
        ),
    },
    "CWE-78": {
        "id": "CWE-78",
        "name": "OS Command Injection",
        "aliases": [
            "command injection",
            "os command injection",
            "shell injection",
            "rce",
        ],
        "summary": (
            "Untrusted data is concatenated into a shell command. The shell "
            "interprets metacharacters such as ; | && and $() as new commands."
        ),
        "impact": "Attackers execute arbitrary commands as the application user.",
        "remediation": (
            "Avoid the shell. Call the target program with an argument list "
            "(subprocess.run([...], shell=False)). If a shell is unavoidable, "
            "allow-list arguments and never interpolate user input."
        ),
    },
    "CWE-79": {
        "id": "CWE-79",
        "name": "Cross-site Scripting",
        "aliases": ["xss", "cross site scripting", "cross-site scripting"],
        "summary": (
            "Untrusted data is written into HTML or JavaScript without encoding. "
            "The browser treats the data as markup or script."
        ),
        "impact": "Attackers run script in a victim browser, steal session tokens, or act as the user.",
        "remediation": (
            "Encode output for the HTML, attribute, or JavaScript context. Prefer "
            "textContent over innerHTML. Apply a Content-Security-Policy. In "
            "templates, keep auto-escaping enabled."
        ),
    },
    "CWE-89": {
        "id": "CWE-89",
        "name": "SQL Injection",
        "aliases": ["sqli", "sql injection", "sql inject"],
        "summary": (
            "Untrusted data is concatenated into a SQL statement. The database "
            "parses the data as SQL syntax rather than as a value."
        ),
        "impact": "Attackers read or modify database rows, bypass authentication, or execute further SQL.",
        "remediation": (
            "Use parameterized queries or bound ORM APIs. Never interpolate user "
            "input into SQL with f-strings, %, format, or concatenation. Example: "
            "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))."
        ),
    },
    "CWE-287": {
        "id": "CWE-287",
        "name": "Improper Authentication",
        "aliases": [
            "broken auth",
            "broken authentication",
            "improper authentication",
            "auth bypass",
        ],
        "summary": (
            "The application accepts an identity without correctly proving it. "
            "Missing session checks, predictable tokens, or skipped verification "
            "let an attacker act as another user."
        ),
        "impact": "Attackers impersonate users or administrators.",
        "remediation": (
            "Verify credentials with a proven library. Bind sessions to a server-side "
            "store. Require authentication on every sensitive route. Do not trust "
            "client-supplied identity claims."
        ),
    },
    "CWE-327": {
        "id": "CWE-327",
        "name": "Use of a Broken or Risky Cryptographic Algorithm",
        "aliases": ["weak crypto", "broken crypto", "md5", "sha1", "des", "rc4"],
        "summary": (
            "The application uses an algorithm that is no longer considered "
            "safe for the purpose, such as MD5 or SHA-1 for integrity, or DES "
            "for confidentiality."
        ),
        "impact": "Attackers forge hashes, recover plaintext, or collide identifiers.",
        "remediation": (
            "Use SHA-256 or SHA-3 for hashing, AES-GCM or ChaCha20-Poly1305 for "
            "encryption, and a password hash such as Argon2, scrypt, or bcrypt. "
            "Do not use MD5, SHA-1, DES, or RC4 for security functions."
        ),
    },
    "CWE-328": {
        "id": "CWE-328",
        "name": "Use of Weak Hash",
        "aliases": ["weak hash", "reversible hash"],
        "summary": (
            "A weak hash such as MD5 or SHA-1 is used where collision resistance "
            "or password storage is required."
        ),
        "impact": "Attackers collide hashes or recover passwords from leaked digests.",
        "remediation": (
            "Store passwords with Argon2, scrypt, or bcrypt. Use SHA-256 or "
            "stronger for integrity. Never store unsalted MD5 or SHA-1 passwords."
        ),
    },
    "CWE-347": {
        "id": "CWE-347",
        "name": "Improper Verification of Cryptographic Signature",
        "aliases": [
            "jwt none",
            "jwt algorithm none",
            "unsigned jwt",
            "jwt verification",
            "broken jwt",
        ],
        "summary": (
            "A signature is missing, skipped, or accepted under an attacker-chosen "
            "algorithm. JWT libraries that honor alg=none or skip verification "
            "accept forged tokens."
        ),
        "impact": "Attackers forge tokens and impersonate any subject.",
        "remediation": (
            "Pin the expected algorithm. Reject alg=none. Verify the signature "
            "with the server key before reading claims. Set jwt.decode(..., "
            "algorithms=['HS256'], options={'verify_signature': True})."
        ),
    },
    "CWE-352": {
        "id": "CWE-352",
        "name": "Cross-Site Request Forgery",
        "aliases": ["csrf", "xsrf", "cross site request forgery"],
        "summary": (
            "A state-changing request is accepted based only on ambient cookies. "
            "A third-party site can trigger the request in the victim browser."
        ),
        "impact": "Attackers change email, transfer funds, or alter settings as the victim.",
        "remediation": (
            "Require an anti-CSRF token on state-changing requests. Set cookies "
            "to SameSite=Lax or Strict. Check Origin or Referer as a defense in depth."
        ),
    },
    "CWE-502": {
        "id": "CWE-502",
        "name": "Deserialization of Untrusted Data",
        "aliases": [
            "insecure deserialization",
            "insecure deserialisation",
            "pickle",
            "unsafe yaml",
            "object injection",
        ],
        "summary": (
            "Untrusted bytes are passed to a deserializer that can construct "
            "arbitrary objects or invoke code, such as pickle.loads or yaml.load "
            "without a safe loader."
        ),
        "impact": "Attackers execute code or tamper with application objects.",
        "remediation": (
            "Do not deserialize untrusted data with pickle, marshal, or yaml.load. "
            "Use JSON or yaml.safe_load. If pickle is required, sign the payload "
            "and restrict types."
        ),
    },
    "CWE-611": {
        "id": "CWE-611",
        "name": "XML External Entity Reference",
        "aliases": ["xxe", "xml external entity", "external entity"],
        "summary": (
            "An XML parser resolves external entities from untrusted documents. "
            "Entities can read local files or trigger outbound requests."
        ),
        "impact": "Attackers read files, scan internal hosts, or cause denial of service.",
        "remediation": (
            "Disable DTDs and external entities. In Python, use defusedxml. Do not "
            "parse untrusted XML with the default xml.etree or lxml settings."
        ),
    },
    "CWE-798": {
        "id": "CWE-798",
        "name": "Use of Hard-coded Credentials",
        "aliases": [
            "hardcoded secrets",
            "hard-coded credentials",
            "hardcoded password",
            "api key in source",
            "embedded secret",
        ],
        "summary": (
            "A password, API key, or private key is stored in source, config, or "
            "an image. Anyone with read access to the artifact obtains the secret."
        ),
        "impact": "Attackers reuse the credential against production systems.",
        "remediation": (
            "Load secrets from a secret manager or environment injected at runtime. "
            "Rotate any secret that was committed. Scan repositories for key patterns."
        ),
    },
    "CWE-918": {
        "id": "CWE-918",
        "name": "Server-Side Request Forgery",
        "aliases": ["ssrf", "server side request forgery", "server-side request forgery"],
        "summary": (
            "The server fetches a URL supplied by the user. The attacker steers "
            "the request toward internal services, cloud metadata, or localhost."
        ),
        "impact": "Attackers read instance metadata, hit internal APIs, or bypass network controls.",
        "remediation": (
            "Allow-list destinations. Resolve the host and reject private, link-local, "
            "and metadata addresses. Disable redirects or re-validate the final URL. "
            "On AWS, require IMDSv2."
        ),
    },
}


_ALIAS_INDEX = {}  # type: Dict[str, str]


def _build_alias_index():
    if _ALIAS_INDEX:
        return
    for cwe_id, entry in CWES.items():
        _ALIAS_INDEX[cwe_id.lower()] = cwe_id
        _ALIAS_INDEX[cwe_id.lower().replace("cwe-", "")] = cwe_id
        _ALIAS_INDEX[entry["name"].lower()] = cwe_id
        for alias in entry["aliases"]:
            _ALIAS_INDEX[alias.lower()] = cwe_id


def resolve_cwe_id(token):
    # type: (str) -> Optional[str]
    """Map a CWE id, number, name, or alias to a canonical CWE-NNN id."""
    _build_alias_index()
    if not token:
        return None
    key = token.strip().lower()
    if key.startswith("cwe"):
        key = key.replace("cwe", "cwe-").replace("cwe--", "cwe-")
        key = key.replace("cwe- ", "cwe-")
    if key in _ALIAS_INDEX:
        return _ALIAS_INDEX[key]
    digits = "".join(ch for ch in key if ch.isdigit())
    if digits and ("cwe" in key or key.isdigit()):
        candidate = "CWE-%s" % digits
        if candidate in CWES:
            return candidate
    return _ALIAS_INDEX.get(key)


def lookup_cwe(token):
    # type: (str) -> Optional[Dict]
    cwe_id = resolve_cwe_id(token)
    if cwe_id is None:
        return None
    return CWES[cwe_id]


def all_cwe_ids():
    # type: () -> List[str]
    return sorted(CWES.keys(), key=lambda item: int(item.split("-")[1]))


def iter_aliases():
    # type: () -> Iterable[str]
    _build_alias_index()
    return _ALIAS_INDEX.keys()
