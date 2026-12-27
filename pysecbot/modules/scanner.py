"""Deterministic AST and regex scanner for pasted snippets."""

import ast
import json
import re
from typing import Any, Dict, List, Optional

from pysecbot.evolution.config import compiled_extra_rules, get_active_genome
from pysecbot.types import Finding
from pysecbot.understanding.codeblocks import detect_language


SQL_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|UNION|DROP)\b",
    re.I,
)
SECRET_RE = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|token|aws_secret)\s*[=:]\s*['\"][^'\"]{6,}['\"]"
)
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")


def _finding(rule_id, cwe, title, severity, evidence, remediation, language):
    return Finding(
        rule_id=rule_id,
        cwe=cwe,
        title=title,
        severity=severity,
        evidence=evidence[:240],
        remediation=remediation,
        language=language,
    )


def _call_name(node):
    # type: (ast.AST) -> str
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        if base:
            return base + "." + node.attr
        return node.attr
    return ""


def _const_str(node):
    # type: (ast.AST) -> Optional[str]
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    # Python 3.8 still emits ast.Str; later versions use ast.Constant.
    if type(node).__name__ == "Str":
        return node.s
    return None


def _joined_text(node):
    # type: (ast.JoinedStr) -> str
    parts = []
    for value in node.values:
        text = _const_str(value)
        if text is not None:
            parts.append(text)
        else:
            parts.append("{expr}")
    return "".join(parts)


class PythonScanner(ast.NodeVisitor):
    def __init__(self, source):
        self.source = source
        self.findings = []  # type: List[Finding]

    def add(self, rule_id, cwe, title, severity, evidence, remediation):
        self.findings.append(
            _finding(rule_id, cwe, title, severity, evidence, remediation, "python")
        )

    def visit_Call(self, node):
        name = _call_name(node.func)
        short = name.split(".")[-1] if name else ""

        if name in ("eval", "exec") or short in ("eval", "exec"):
            self.add(
                "py-eval",
                "CWE-78",
                "Dynamic code execution",
                "high",
                "call to %s()" % (name or short),
                "Do not eval or exec untrusted strings. Parse data with json.loads or a dedicated parser.",
            )

        if name in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads"):
            self.add(
                "py-pickle",
                "CWE-502",
                "Insecure deserialization",
                "critical",
                "call to %s" % name,
                "Do not unpickle untrusted data. Use JSON or another data-only format.",
            )

        if name in ("yaml.load", "yaml.unsafe_load", "yaml.full_load"):
            loader_safe = False
            for keyword in node.keywords:
                if keyword.arg == "Loader":
                    loader_name = _call_name(keyword.value)
                    if "Safe" in loader_name:
                        loader_safe = True
            if not loader_safe:
                self.add(
                    "py-yaml-load",
                    "CWE-502",
                    "Unsafe YAML load",
                    "high",
                    "call to %s without SafeLoader" % name,
                    "Use yaml.safe_load for untrusted YAML.",
                )

        if name in ("os.system", "os.popen"):
            self.add(
                "py-os-system",
                "CWE-78",
                "OS command injection",
                "critical",
                "call to %s" % name,
                "Replace os.system with subprocess.run([...], shell=False) and an argument list.",
            )

        if name in (
            "subprocess.call",
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.check_output",
            "subprocess.check_call",
        ):
            shell_true = False
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    value = keyword.value
                    if isinstance(value, ast.Constant) and value.value is True:
                        shell_true = True
                    if type(value).__name__ == "NameConstant" and value.value is True:
                        shell_true = True
            if shell_true:
                self.add(
                    "py-subprocess-shell",
                    "CWE-78",
                    "subprocess with shell=True",
                    "critical",
                    "%s(..., shell=True)" % name,
                    "Pass an argument list and keep shell=False.",
                )

        if name in ("hashlib.md5", "hashlib.sha1", "md5", "sha1"):
            self.add(
                "py-weak-hash",
                "CWE-328",
                "Weak hash algorithm",
                "medium",
                "call to %s" % name,
                "Use SHA-256 or stronger for integrity, and Argon2/bcrypt/scrypt for passwords.",
            )

        if name in ("jwt.decode",):
            verify_false = False
            algorithms_none = False
            for keyword in node.keywords:
                if keyword.arg in ("verify", "verify_signature"):
                    value = keyword.value
                    if isinstance(value, ast.Constant) and value.value is False:
                        verify_false = True
                    if type(value).__name__ == "NameConstant" and value.value is False:
                        verify_false = True
                if keyword.arg == "algorithms":
                    text = ast.dump(keyword.value)
                    if "none" in text.lower():
                        algorithms_none = True
                if keyword.arg == "options":
                    dumped = ast.dump(keyword.value).lower()
                    if "verify_signature" in dumped and "false" in dumped:
                        verify_false = True
            # algorithms is often positional arg 3
            if len(node.args) >= 3:
                dumped = ast.dump(node.args[2]).lower()
                if "none" in dumped:
                    algorithms_none = True
            if verify_false or algorithms_none:
                self.add(
                    "py-jwt-verify",
                    "CWE-347",
                    "JWT signature not verified",
                    "critical",
                    "jwt.decode with verification disabled or alg none",
                    "Pin algorithms and verify the signature before trusting claims.",
                )

        if short in ("execute", "executemany") and node.args:
            arg0 = node.args[0]
            sql_text = _const_str(arg0)
            if isinstance(arg0, ast.JoinedStr):
                sql_text = _joined_text(arg0)
                if SQL_RE.search(sql_text or ""):
                    self.add(
                        "py-sql-fstring",
                        "CWE-89",
                        "SQL injection via f-string",
                        "critical",
                        sql_text,
                        "Use a parameterized query: cursor.execute('... WHERE id = %s', (user_id,)).",
                    )
            elif isinstance(arg0, ast.BinOp):
                self.add(
                    "py-sql-concat",
                    "CWE-89",
                    "SQL injection via string concatenation",
                    "critical",
                    "execute() argument is a concatenated expression",
                    "Bind parameters instead of concatenating SQL.",
                )
            elif isinstance(arg0, ast.Call) and _call_name(arg0.func).endswith("format"):
                self.add(
                    "py-sql-format",
                    "CWE-89",
                    "SQL injection via str.format",
                    "critical",
                    "execute() argument uses format()",
                    "Bind parameters instead of formatting SQL.",
                )
            elif sql_text and SQL_RE.search(sql_text) and "%" in sql_text and len(node.args) == 1:
                # ".... %s" % value passed as a single already-formatted string is handled below
                pass

        if name in ("requests.get", "requests.post", "requests.request", "urllib.request.urlopen", "urlopen"):
            if node.args and not _const_str(node.args[0]):
                self.add(
                    "py-ssrf",
                    "CWE-918",
                    "Server-side request forgery",
                    "high",
                    "%s called with a non-constant URL" % name,
                    "Allow-list destinations and reject private, link-local, and metadata addresses.",
                )

        xml_source = any(
            token in self.source
            for token in ("xml.", "xml ", "ElementTree", "minidom", "lxml", "pulldom", "sax")
        )
        if short in ("parse", "parseString", "fromstring", "XML") and (
            xml_source
            or any(token in name for token in ("xml", "etree", "minidom", "pulldom", "sax", "lxml", "ET"))
        ):
            self.add(
                "py-xxe",
                "CWE-611",
                "XML parser may resolve external entities",
                "high",
                "call to %s" % name,
                "Parse untrusted XML with defusedxml and disable DTDs.",
            )

        if short == "open" and node.args and not _const_str(node.args[0]):
            self.add(
                "py-path-open",
                "CWE-22",
                "Path traversal via open()",
                "high",
                "open() called with a non-constant path",
                "Resolve the path and require it to stay under an allow-listed directory.",
            )

        self.generic_visit(node)

    def visit_JoinedStr(self, node):
        text = _joined_text(node)
        if SQL_RE.search(text):
            self.add(
                "py-sql-fstring-assign",
                "CWE-89",
                "SQL injection via f-string",
                "critical",
                text,
                "Use a parameterized query instead of interpolating values into SQL.",
            )
        self.generic_visit(node)

    def visit_BinOp(self, node):
        if isinstance(node.op, ast.Mod):
            left = _const_str(node.left)
            if left and SQL_RE.search(left):
                self.add(
                    "py-sql-percent",
                    "CWE-89",
                    "SQL injection via percent formatting",
                    "critical",
                    left,
                    "Bind parameters instead of using % formatting on SQL.",
                )
        if isinstance(node.op, ast.Add):
            left = _const_str(node.left) or ""
            right = _const_str(node.right) or ""
            combined = left + right
            if SQL_RE.search(combined) or SQL_RE.search(left) or SQL_RE.search(right):
                self.add(
                    "py-sql-add",
                    "CWE-89",
                    "SQL injection via concatenation",
                    "critical",
                    combined or left or right or "SQL string concatenation",
                    "Bind parameters instead of concatenating SQL.",
                )
        self.generic_visit(node)

    def visit_Assign(self, node):
        value = _const_str(node.value)
        min_len = int(get_active_genome().get("secret_min_len") or 6)
        if value and len(value) >= min_len:
            for target in node.targets:
                name = ""
                if isinstance(target, ast.Name):
                    name = target.id.lower()
                if any(key in name for key in ("password", "secret", "api_key", "apikey", "token", "passwd")):
                    self.add(
                        "py-hardcoded-secret",
                        "CWE-798",
                        "Hard-coded credential",
                        "high",
                        "%s assigned a string literal" % name,
                        "Load secrets from a secret manager or runtime environment, then rotate the exposed value.",
                    )
        self.generic_visit(node)


def scan_python(code):
    # type: (str) -> List[Finding]
    findings = []  # type: List[Finding]
    try:
        tree = ast.parse(code)
        visitor = PythonScanner(code)
        visitor.visit(tree)
        findings.extend(visitor.findings)
    except SyntaxError:
        findings.extend(scan_python_regex(code))
    findings.extend(scan_secrets(code, "python"))
    return _dedupe(findings)


def scan_python_regex(code):
    # type: (str) -> List[Finding]
    findings = []
    patterns = (
        (r"\bos\.system\s*\(", "py-os-system", "CWE-78", "OS command injection", "critical",
         "Replace os.system with subprocess.run([...], shell=False)."),
        (r"\bpickle\.loads?\s*\(", "py-pickle", "CWE-502", "Insecure deserialization", "critical",
         "Do not unpickle untrusted data."),
        (r"\byaml\.load\s*\(", "py-yaml-load", "CWE-502", "Unsafe YAML load", "high",
         "Use yaml.safe_load."),
        (r"\beval\s*\(", "py-eval", "CWE-78", "Dynamic code execution", "high",
         "Do not eval untrusted strings."),
        (r"shell\s*=\s*True", "py-subprocess-shell", "CWE-78", "subprocess with shell=True", "critical",
         "Keep shell=False."),
        (r"hashlib\.(md5|sha1)\s*\(", "py-weak-hash", "CWE-328", "Weak hash algorithm", "medium",
         "Use SHA-256 or a password hash."),
        (r"f['\"].*\b(SELECT|INSERT|UPDATE|DELETE)\b", "py-sql-fstring", "CWE-89", "SQL injection via f-string", "critical",
         "Use a parameterized query."),
        (r"jwt\.decode\([^)]*verify\s*=\s*False", "py-jwt-verify", "CWE-347", "JWT signature not verified", "critical",
         "Verify JWT signatures."),
    )
    for pattern, rule_id, cwe, title, severity, remediation in patterns:
        match = re.search(pattern, code, re.I | re.S)
        if match:
            findings.append(_finding(rule_id, cwe, title, severity, match.group(0), remediation, "python"))
    return findings


def scan_javascript(code):
    # type: (str) -> List[Finding]
    findings = []
    rules = (
        (r"\.innerHTML\s*=", "js-innerhtml", "CWE-79", "DOM XSS via innerHTML", "high",
         "Assign text with textContent, or sanitize HTML with a proven sanitizer."),
        (r"document\.write\s*\(", "js-document-write", "CWE-79", "DOM XSS via document.write", "high",
         "Avoid document.write. Write text nodes instead."),
        (r"dangerouslySetInnerHTML", "js-dangerously-set", "CWE-79", "React XSS via dangerouslySetInnerHTML", "high",
         "Avoid dangerouslySetInnerHTML or sanitize the HTML first."),
        (r"\beval\s*\(", "js-eval", "CWE-78", "JavaScript eval", "high",
         "Do not eval untrusted strings."),
        (r"child_process.*\bexec(Sync)?\s*\(", "js-child-exec", "CWE-78", "Command injection via child_process.exec", "critical",
         "Use execFile or spawn with an argument list."),
        (r"\bexec\s*\(\s*[`'\"][^`'\"]*\$\{", "js-exec-template", "CWE-78", "Command injection via template string", "critical",
         "Do not interpolate user input into a shell command."),
    )
    for pattern, rule_id, cwe, title, severity, remediation in rules:
        match = re.search(pattern, code, re.I | re.S)
        if match:
            findings.append(_finding(rule_id, cwe, title, severity, match.group(0), remediation, "javascript"))
    findings.extend(scan_secrets(code, "javascript"))
    return _dedupe(findings)


def scan_sql(code):
    # type: (str) -> List[Finding]
    findings = []
    if re.search(r"['\"].*\+|%\s*\(|f['\"]|\|\|", code) and SQL_RE.search(code):
        findings.append(
            _finding(
                "sql-concat",
                "CWE-89",
                "SQL injection via dynamic SQL",
                "critical",
                code.strip().splitlines()[0],
                "Use bound parameters in the application driver.",
                "sql",
            )
        )
    if re.search(r"\bOR\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", code, re.I):
        findings.append(
            _finding(
                "sql-tautology",
                "CWE-89",
                "SQL injection tautology payload",
                "high",
                "OR equality tautology in SQL",
                "Treat this as an injection payload. Parameterize the query that accepted it.",
                "sql",
            )
        )
    return findings


def _walk_json(node, path=""):
    if isinstance(node, dict):
        yield path, node
        for key, value in node.items():
            for item in _walk_json(value, path + "/" + str(key)):
                yield item
    elif isinstance(node, list):
        for index, value in enumerate(node):
            for item in _walk_json(value, path + "[%d]" % index):
                yield item


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def scan_iam(code):
    # type: (str) -> List[Finding]
    findings = []
    parsed = None
    text = code.strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
            except ValueError:
                parsed = None

    if parsed is not None:
        for _path, obj in _walk_json(parsed):
            if not isinstance(obj, dict):
                continue
            actions = [str(item) for item in _as_list(obj.get("Action") or obj.get("action"))]
            resources = [str(item) for item in _as_list(obj.get("Resource") or obj.get("resource"))]
            principal = obj.get("Principal") or obj.get("principal")
            effect = str(obj.get("Effect") or obj.get("effect") or "Allow")
            if effect.lower() != "allow":
                continue
            if any(action == "*" or action.endswith(":*") for action in actions):
                findings.append(
                    _finding(
                        "iam-wildcard-action",
                        "CWE-269",
                        "IAM wildcard Action",
                        "critical",
                        "Action includes * or service:*",
                        "Replace wildcards with specific actions and resource ARNs.",
                        "iam",
                    )
                )
            if any(res == "*" for res in resources) and any(
                "PassRole" in action or action in ("*", "iam:*") for action in actions
            ):
                findings.append(
                    _finding(
                        "iam-passrole-star",
                        "CWE-269",
                        "iam:PassRole on Resource *",
                        "critical",
                        "PassRole or wildcard action with Resource *",
                        "Scope iam:PassRole to specific role ARNs and add PassedToService conditions.",
                        "iam",
                    )
                )
            if principal == "*" or principal == {"AWS": "*"}:
                findings.append(
                    _finding(
                        "iam-principal-star",
                        "CWE-284",
                        "Wildcard Principal",
                        "high",
                        "Principal is *",
                        "Name specific principals. Do not grant public access.",
                        "iam",
                    )
                )
    else:
        if re.search(r'"Action"\s*:\s*"\*"', code) or re.search(r'"Action"\s*:\s*\[\s*"\*"', code):
            findings.append(
                _finding(
                    "iam-wildcard-action",
                    "CWE-269",
                    "IAM wildcard Action",
                    "critical",
                    'Action: "*"',
                    "Replace wildcards with specific actions.",
                    "iam",
                )
            )
        if "PassRole" in code and re.search(r'"Resource"\s*:\s*"\*"', code):
            findings.append(
                _finding(
                    "iam-passrole-star",
                    "CWE-269",
                    "iam:PassRole on Resource *",
                    "critical",
                    "iam:PassRole with Resource *",
                    "Scope PassRole to specific role ARNs.",
                    "iam",
                )
            )
    return _dedupe(findings)


def scan_terraform(code):
    # type: (str) -> List[Finding]
    findings = []
    rules = (
        (r'acl\s*=\s*"public-read', "tf-s3-acl", "CWE-284", "Public S3 ACL", "critical",
         "Remove public-read ACLs and enable Block Public Access."),
        (r"0\.0\.0\.0/0", "tf-open-cidr", "CWE-284", "Security group open to the world", "high",
         "Restrict cidr_blocks to known networks."),
        (r"::/0", "tf-open-cidr6", "CWE-284", "Security group open to the IPv6 internet", "high",
         "Restrict ipv6_cidr_blocks to known networks."),
        (r"storage_encrypted\s*=\s*false", "tf-rds-unencrypted", "CWE-311", "Unencrypted RDS storage", "high",
         "Set storage_encrypted = true and use a KMS key."),
        (r'http_tokens\s*=\s*"optional"', "tf-imdsv1", "CWE-918", "IMDSv1 allowed", "high",
         "Set http_tokens = \"required\" to enforce IMDSv2."),
        (r'Action\s*=\s*"\*"', "tf-iam-wildcard", "CWE-269", "IAM wildcard Action", "critical",
         "Replace Action * with specific actions."),
        (r"publicly_accessible\s*=\s*true", "tf-rds-public", "CWE-284", "Publicly accessible database", "high",
         "Set publicly_accessible = false and place the database on private subnets."),
        (r'principals\s*\{[^}]*identifiers\s*=\s*\["\*"\]', "tf-principal-star", "CWE-284", "Wildcard principal", "high",
         "Name specific principals."),
    )
    for pattern, rule_id, cwe, title, severity, remediation in rules:
        match = re.search(pattern, code, re.I | re.S)
        if match:
            findings.append(_finding(rule_id, cwe, title, severity, match.group(0), remediation, "terraform"))
    if re.search(r'allUsers|allAuthenticatedUsers', code):
        findings.append(
            _finding(
                "tf-gcs-public",
                "CWE-284",
                "Public GCS IAM binding",
                "critical",
                "allUsers or allAuthenticatedUsers",
                "Remove public GCS members and enable public access prevention.",
                "terraform",
            )
        )
    return _dedupe(findings)


def scan_secrets(code, language):
    # type: (str, str) -> List[Finding]
    findings = []
    match = AWS_KEY_RE.search(code)
    if match:
        findings.append(
            _finding(
                "secret-aws-key",
                "CWE-798",
                "Hard-coded AWS access key id",
                "critical",
                match.group(0),
                "Revoke the key, rotate credentials, and load secrets at runtime.",
                language,
            )
        )
    match = PRIVATE_KEY_RE.search(code)
    if match:
        findings.append(
            _finding(
                "secret-private-key",
                "CWE-798",
                "Hard-coded private key",
                "critical",
                match.group(0),
                "Remove the key from source, rotate it, and store it in a secret manager.",
                language,
            )
        )
    match = SECRET_RE.search(code)
    if match:
        findings.append(
            _finding(
                "secret-assignment",
                "CWE-798",
                "Hard-coded credential",
                "high",
                match.group(0)[:80],
                "Load secrets from a secret manager or runtime environment, then rotate the exposed value.",
                language,
            )
        )
    return findings


def scan_generic(code):
    # type: (str) -> List[Finding]
    findings = []
    findings.extend(scan_python_regex(code))
    findings.extend(scan_javascript(code))
    findings.extend(scan_sql(code))
    findings.extend(scan_iam(code))
    findings.extend(scan_terraform(code))
    findings.extend(scan_secrets(code, "unknown"))
    if re.search(r"csrf_exempt|@csrf_exempt", code):
        findings.append(
            _finding(
                "csrf-exempt",
                "CWE-352",
                "CSRF protection disabled",
                "high",
                "csrf_exempt",
                "Remove csrf_exempt and require an anti-CSRF token on state-changing requests.",
                "unknown",
            )
        )
    return _dedupe(findings)


def _dedupe(findings):
    # type: (List[Finding]) -> List[Finding]
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.rule_id, finding.cwe, finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _apply_genome(findings, code, language):
    # type: (List[Finding], str, str) -> List[Finding]
    genome = get_active_genome()
    disabled = set(genome.get("disabled_builtin") or [])
    kept = [item for item in findings if item.rule_id not in disabled]
    lang = language or "unknown"
    for spec, pattern in compiled_extra_rules(genome):
        languages = spec.get("languages") or ()
        if lang not in languages and "unknown" not in languages:
            continue
        match = pattern.search(code or "")
        if not match:
            continue
        kept.append(
            _finding(
                spec["id"],
                spec["cwe"],
                spec["title"],
                spec["severity"],
                match.group(0),
                spec["remediation"],
                lang,
            )
        )
    return _dedupe(kept)


def scan_snippet(code, language=""):
    # type: (str, str) -> List[Finding]
    if not code or not code.strip():
        return []
    lang = detect_language(code, language)
    if lang == "python":
        findings = scan_python(code)
    elif lang == "javascript":
        findings = scan_javascript(code)
    elif lang == "sql":
        findings = scan_sql(code)
        findings.extend(scan_secrets(code, "sql"))
    elif lang == "iam":
        findings = scan_iam(code)
        findings.extend(scan_secrets(code, "iam"))
    elif lang == "terraform":
        findings = scan_terraform(code)
        findings.extend(scan_secrets(code, "terraform"))
    else:
        findings = scan_generic(code)
    # Cross-language secret and obvious patterns still apply.
    if lang != "unknown":
        extra = scan_generic(code) if not findings else []
        findings = _dedupe(findings + extra)
    return _apply_genome(findings, code, lang)


def scan_blocks(blocks):
    # type: (List[Dict[str, Any]]) -> List[Finding]
    findings = []
    for block in blocks or []:
        findings.extend(scan_snippet(block.get("code") or "", block.get("language") or ""))
    return _dedupe(findings)
