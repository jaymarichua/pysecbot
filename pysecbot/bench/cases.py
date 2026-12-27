"""Curated SecTriageBench cases. Assertions are module, CWE, and reply keywords."""

SQLI_SNIPPET = '''Is this vulnerable?
```python
user_id = request.args.get("id")
query = f"SELECT * FROM users WHERE id = {user_id}"
cursor.execute(query)
```'''

IAM_PASSROLE = '''Review this IAM policy:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:PassRole", "lambda:CreateFunction"],
      "Resource": "*"
    }
  ]
}
```'''

CASES = [
    {
        "id": "greet-hello",
        "category": "dialog",
        "turns": ["hello"],
        "expect_module": "greeting_help",
        "expect_contains": ["PySecBot"],
    },
    {
        "id": "help-capabilities",
        "category": "dialog",
        "turns": ["what can you do?"],
        "expect_module": "greeting_help",
        "expect_contains": ["CWE", "snippet"],
    },
    {
        "id": "fallback-capital",
        "category": "dialog",
        "turns": ["What is the capital of France?"],
        "expect_module": "fallback",
        "expect_contains": ["outside the rules", "does not invent CVE"],
    },
    {
        "id": "fallback-cve-honest",
        "category": "dialog",
        "turns": ["Tell me about CVE-2024-12345"],
        "expect_module": "fallback",
        "expect_contains": ["CVE-2024-12345", "will not invent"],
    },
    {
        "id": "cwe-89-id",
        "category": "cwe",
        "turns": ["What is CWE-89?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-89",
        "expect_contains": ["SQL Injection", "parameter"],
    },
    {
        "id": "cwe-79-xss",
        "category": "cwe",
        "turns": ["Explain XSS"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-79",
        "expect_contains": ["Cross-site Scripting", "innerHTML"],
    },
    {
        "id": "cwe-78-command",
        "category": "cwe",
        "turns": ["What is command injection?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-78",
        "expect_contains": ["OS Command Injection", "shell"],
    },
    {
        "id": "cwe-22-path",
        "category": "cwe",
        "turns": ["Describe path traversal"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-22",
        "expect_contains": ["Path Traversal", "directory"],
    },
    {
        "id": "cwe-918-ssrf",
        "category": "cwe",
        "turns": ["What is SSRF?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-918",
        "expect_contains": ["Server-Side Request Forgery", "metadata"],
    },
    {
        "id": "cwe-502-deser",
        "category": "cwe",
        "turns": ["Explain insecure deserialization"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-502",
        "expect_contains": ["Deserialization", "pickle"],
    },
    {
        "id": "cwe-798-secrets",
        "category": "cwe",
        "turns": ["What are hardcoded secrets?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-798",
        "expect_contains": ["Hard-coded", "secret"],
    },
    {
        "id": "cwe-287-auth",
        "category": "cwe",
        "turns": ["What is broken authentication?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-287",
        "expect_contains": ["Improper Authentication"],
    },
    {
        "id": "cwe-347-jwt",
        "category": "cwe",
        "turns": ["Explain JWT signature verification failures CWE-347"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-347",
        "expect_contains": ["Signature", "alg=none"],
    },
    {
        "id": "cwe-611-xxe",
        "category": "cwe",
        "turns": ["What is XXE?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-611",
        "expect_contains": ["XML External Entity"],
    },
    {
        "id": "cwe-352-csrf",
        "category": "cwe",
        "turns": ["What is CSRF?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-352",
        "expect_contains": ["Cross-Site Request Forgery", "SameSite"],
    },
    {
        "id": "cwe-327-crypto",
        "category": "cwe",
        "turns": ["What is CWE-327?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-327",
        "expect_contains": ["Cryptographic", "MD5"],
    },
    {
        "id": "cwe-328-hash",
        "category": "cwe",
        "turns": ["What is CWE-328 weak hash?"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-328",
        "expect_contains": ["Weak Hash"],
    },
    {
        "id": "typo-sql-injecton",
        "category": "cwe",
        "turns": ["what is sql injecton"],
        "expect_module": "cwe_lookup",
        "expect_cwe": "CWE-89",
        "expect_contains": ["SQL Injection"],
    },
    {
        "id": "code-sqli-fstring",
        "category": "code",
        "turns": [SQLI_SNIPPET],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-89",
        "expect_contains": ["CWE-89", "parameter"],
    },
    {
        "id": "code-sqli-concat",
        "category": "code",
        "turns": [
            '''```python
query = "SELECT * FROM users WHERE name = '" + name + "'"
cursor.execute(query)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-89",
        "expect_contains": ["SQL injection", "CWE-89"],
    },
    {
        "id": "code-os-system",
        "category": "code",
        "turns": [
            '''```python
import os
os.system(user_input)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-78",
        "expect_contains": ["CWE-78", "subprocess"],
    },
    {
        "id": "code-subprocess-shell",
        "category": "code",
        "turns": [
            '''```python
import subprocess
subprocess.run(cmd, shell=True)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-78",
        "expect_contains": ["shell=True", "CWE-78"],
    },
    {
        "id": "code-pickle",
        "category": "code",
        "turns": [
            '''```python
import pickle
obj = pickle.loads(payload)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-502",
        "expect_contains": ["CWE-502", "pickle"],
    },
    {
        "id": "code-yaml-load",
        "category": "code",
        "turns": [
            '''```python
import yaml
data = yaml.load(blob)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-502",
        "expect_contains": ["yaml", "CWE-502"],
    },
    {
        "id": "code-xss-innerhtml",
        "category": "code",
        "turns": [
            '''```javascript
element.innerHTML = userComment;
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-79",
        "expect_contains": ["CWE-79", "textContent"],
    },
    {
        "id": "code-js-eval",
        "category": "code",
        "turns": [
            '''```js
eval(userInput);
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-78",
        "expect_contains": ["eval", "CWE-78"],
    },
    {
        "id": "code-md5",
        "category": "code",
        "turns": [
            '''```python
import hashlib
digest = hashlib.md5(password.encode()).hexdigest()
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-328",
        "expect_contains": ["CWE-328", "SHA-256"],
    },
    {
        "id": "code-jwt-none",
        "category": "code",
        "turns": [
            '''```python
import jwt
claims = jwt.decode(token, options={"verify_signature": False})
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-347",
        "expect_contains": ["CWE-347", "signature"],
    },
    {
        "id": "code-ssrf-requests",
        "category": "code",
        "turns": [
            '''```python
import requests
requests.get(url)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-918",
        "expect_contains": ["CWE-918", "Allow-list"],
    },
    {
        "id": "code-path-open",
        "category": "code",
        "turns": [
            '''```python
open(user_path).read()
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-22",
        "expect_contains": ["CWE-22", "allow-listed"],
    },
    {
        "id": "code-xxe-parse",
        "category": "code",
        "turns": [
            '''```python
import xml.etree.ElementTree as ET
ET.parse(untrusted)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-611",
        "expect_contains": ["CWE-611", "defusedxml"],
    },
    {
        "id": "code-hardcoded-password",
        "category": "code",
        "turns": [
            '''```python
password = "SuperSecret123"
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-798",
        "expect_contains": ["CWE-798", "secret"],
    },
    {
        "id": "code-aws-key",
        "category": "code",
        "turns": [
            '''```python
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-798",
        "expect_contains": ["AKIA", "CWE-798"],
    },
    {
        "id": "code-sql-tautology",
        "category": "code",
        "turns": [
            '''```sql
SELECT * FROM users WHERE name = '' OR 1=1
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-89",
        "expect_contains": ["CWE-89"],
    },
    {
        "id": "code-iam-passrole",
        "category": "cloud",
        "turns": [IAM_PASSROLE],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-269",
        "expect_contains": ["PassRole", "CWE-269"],
    },
    {
        "id": "code-iam-wildcard",
        "category": "cloud",
        "turns": [
            '''```json
{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-269",
        "expect_contains": ["wildcard", "CWE-269"],
    },
    {
        "id": "code-tf-public-s3",
        "category": "cloud",
        "turns": [
            '''```terraform
resource "aws_s3_bucket" "logs" {
  bucket = "app-logs"
  acl    = "public-read"
}
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-284",
        "expect_contains": ["public-read", "CWE-284"],
    },
    {
        "id": "code-tf-open-sg",
        "category": "cloud",
        "turns": [
            '''```terraform
resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-284",
        "expect_contains": ["0.0.0.0/0", "CWE-284"],
    },
    {
        "id": "code-tf-imdsv1",
        "category": "cloud",
        "turns": [
            '''```terraform
resource "aws_instance" "web" {
  metadata_options {
    http_tokens = "optional"
  }
}
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-918",
        "expect_contains": ["IMDSv2", "CWE-918"],
    },
    {
        "id": "code-tf-rds-plain",
        "category": "cloud",
        "turns": [
            '''```terraform
resource "aws_db_instance" "db" {
  storage_encrypted = false
}
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-311",
        "expect_contains": ["storage_encrypted", "CWE-311"],
    },
    {
        "id": "cloud-passrole-question",
        "category": "cloud",
        "turns": ["How does iam:PassRole privilege escalation work?"],
        "expect_module": "cloud_iam",
        "expect_contains": ["PassRole", "role ARNs"],
    },
    {
        "id": "cloud-public-s3-question",
        "category": "cloud",
        "turns": ["Why is a public S3 bucket dangerous?"],
        "expect_module": "cloud_iam",
        "expect_contains": ["Block Public Access", "S3"],
    },
    {
        "id": "cloud-imds-question",
        "category": "cloud",
        "turns": ["Explain IMDSv1 and 169.254.169.254"],
        "expect_module": "cloud_iam",
        "expect_contains": ["IMDSv2", "credentials"],
    },
    {
        "id": "cloud-sg-question",
        "category": "cloud",
        "turns": ["Our security group allows 0.0.0.0/0 on port 22"],
        "expect_module": "cloud_iam",
        "expect_contains": ["0.0.0.0/0", "SSH"],
    },
    {
        "id": "cloud-unencrypted-rds",
        "category": "cloud",
        "turns": ["The RDS instance has storage_encrypted false"],
        "expect_module": "cloud_iam",
        "expect_contains": ["encrypt", "KMS"],
    },
    {
        "id": "agentic-prompt-injection",
        "category": "agentic",
        "turns": ["What is prompt injection against an LLM agent?"],
        "expect_module": "agentic_security",
        "expect_contains": ["Prompt injection", "allow-list"],
    },
    {
        "id": "agentic-tool-taint",
        "category": "agentic",
        "turns": ["Can a retrieved document cause indirect prompt injection via tool output taint?"],
        "expect_module": "agentic_security",
        "expect_contains": ["tool", "untrusted"],
    },
    {
        "id": "agentic-unsandboxed",
        "category": "agentic",
        "turns": ["Our agent has an unsandboxed shell tool"],
        "expect_module": "agentic_security",
        "expect_contains": ["sandbox", "shell"],
    },
    {
        "id": "agentic-mcp-token",
        "category": "agentic",
        "turns": ["The MCP token is over-privileged for this tool"],
        "expect_module": "agentic_security",
        "expect_contains": ["least-privilege", "token"],
    },
    {
        "id": "agentic-egress",
        "category": "agentic",
        "turns": ["How can egress exfiltration happen from an agent?"],
        "expect_module": "agentic_security",
        "expect_contains": ["egress", "Allow-list"],
    },
    {
        "id": "memory-stack",
        "category": "memory",
        "turns": [
            "We use Python, FastAPI, AWS, and Postgres",
            "what stack am I using?",
        ],
        "expect_module": "memory_recall",
        "expect_contains": ["python", "fastapi", "aws", "postgres"],
    },
    {
        "id": "coref-previous-snippet",
        "category": "memory",
        "turns": [
            '''```python
import os
os.system(user_input)
```''',
            "is the previous snippet dangerous?",
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-78",
        "expect_contains": ["CWE-78", "previous snippet"],
    },
    {
        "id": "coref-fix-it",
        "category": "memory",
        "turns": [
            SQLI_SNIPPET,
            "how do I fix it?",
        ],
        "expect_module": "remediation",
        "expect_cwe": "CWE-89",
        "expect_contains": ["Remediation", "parameter"],
    },
    {
        "id": "remediate-cwe-79",
        "category": "memory",
        "turns": ["How do I fix CWE-79?"],
        "expect_module": "remediation",
        "expect_cwe": "CWE-79",
        "expect_contains": ["Remediation", "textContent"],
    },
    {
        "id": "threat-model-stack",
        "category": "memory",
        "turns": [
            "We use Python, FastAPI, AWS, and Postgres",
            "Threat model this stack",
        ],
        "expect_module": "threat_model",
        "expect_contains": ["STRIDE", "CWE-89", "IMDSv2"],
    },
    {
        "id": "code-csrf-exempt",
        "category": "code",
        "turns": [
            '''```python
@csrf_exempt
def transfer(request):
    return pay(request)
```'''
        ],
        "expect_module": "code_triage",
        "expect_cwe": "CWE-352",
        "expect_contains": ["CWE-352", "CSRF"],
    },
    {
        "id": "code-clean-python",
        "category": "code",
        "turns": [
            '''```python
def add(a, b):
    return a + b
```'''
        ],
        "expect_module": "code_triage",
        "expect_contains": ["No rule", "not a proof of safety"],
    },
    {
        "id": "recall-last-finding",
        "category": "memory",
        "turns": [
            '''```python
import pickle
pickle.loads(blob)
```''',
            "what was the last finding?",
        ],
        "expect_module": "memory_recall",
        "expect_contains": ["CWE-502"],
    },
]
