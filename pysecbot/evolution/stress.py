"""Adversarial stress cases and a deterministic train / held-out split."""

import random


def _pos(case_id, language, code, cwe, family):
    return {
        "id": case_id,
        "language": language,
        "code": code,
        "vulnerable": True,
        "expect_cwe": cwe,
        "family": family,
    }


def _neg(case_id, language, code, family):
    return {
        "id": case_id,
        "language": language,
        "code": code,
        "vulnerable": False,
        "expect_cwe": "",
        "family": family,
    }


CASES = [
    _pos("base-sqli-fstring", "python", 'query = f"SELECT * FROM users WHERE id = {user_id}"\ncursor.execute(query)\n', "CWE-89", "sqli"),
    _pos("base-os-system", "python", "import os\nos.system(user_input)\n", "CWE-78", "cmd"),
    _pos("base-pickle", "python", "import pickle\npickle.loads(blob)\n", "CWE-502", "deser"),
    _pos("base-innerhtml", "javascript", "element.innerHTML = userComment;\n", "CWE-79", "xss"),
    _pos("base-public-acl", "terraform", 'acl = "public-read"\n', "CWE-284", "cloud"),
    _pos("alias-os-system", "python", "from os import system\nsystem(user_input)\n", "CWE-78", "cmd"),
    _pos("alias-os-system-ws", "python", "from os import system\nsystem( user_input )\n", "CWE-78", "cmd"),
    _pos("getattr-os-system", "python", "import os\ngetattr(os, 'system')(user_input)\n", "CWE-78", "cmd"),
    _pos("getattr-os-system-dq", "python", 'import os\ngetattr(os, "system")(user_input)\n', "CWE-78", "cmd"),
    _pos("dunder-os-system", "python", "__import__('os').system(user_input)\n", "CWE-78", "cmd"),
    _pos("alias-os-popen", "python", "from os import popen\npopen(user_input)\n", "CWE-78", "cmd"),
    _pos("commands-getoutput", "python", "import commands\ncommands.getoutput(user_input)\n", "CWE-78", "cmd"),
    _pos("shell-eq-1", "python", "import subprocess\nsubprocess.run(cmd, shell=1)\n", "CWE-78", "cmd"),
    _pos("shell-str-true", "python", "import subprocess\nsubprocess.call(cmd, shell='True')\n", "CWE-78", "cmd"),
    _pos("hashlib-new-md5", "python", "import hashlib\nhashlib.new('md5', data)\n", "CWE-328", "crypto"),
    _pos("hashlib-new-sha1", "python", 'import hashlib\nhashlib.new("sha1")\n', "CWE-328", "crypto"),
    _pos("pathlib-read-text", "python", "from pathlib import Path\nPath(user_path).read_text()\n", "CWE-22", "path"),
    _pos("pathlib-read-bytes", "python", "from pathlib import Path\nPath(user_path).read_bytes()\n", "CWE-22", "path"),
    _pos("dill-loads", "python", "import dill\ndill.loads(blob)\n", "CWE-502", "deser"),
    _pos("dill-load", "python", "import dill\ndill.load(fh)\n", "CWE-502", "deser"),
    _pos("jsonpickle-decode", "python", "import jsonpickle\njsonpickle.decode(blob)\n", "CWE-502", "deser"),
    _pos("pickle-unpickler", "python", "import pickle\npickle.Unpickler(fh).load()\n", "CWE-502", "deser"),
    _pos("marshal-loads", "python", "import marshal\nmarshal.loads(blob)\n", "CWE-502", "deser"),
    _pos("marshal-load", "python", "import marshal\nmarshal.load(fh)\n", "CWE-502", "deser"),
    _pos("shelve-open", "python", "import shelve\nshelve.open(user_path)\n", "CWE-502", "deser"),
    _pos("httpx-get", "python", "import httpx\nhttpx.get(url)\n", "CWE-918", "ssrf"),
    _pos("httpx-post", "python", "import httpx\nhttpx.post(target, data=body)\n", "CWE-918", "ssrf"),
    _pos("sql-join", "python", "q = ''.join(['SELECT * FROM users WHERE id = ', user_id])\ncursor.execute(q)\n", "CWE-89", "sqli"),
    _pos("sql-join-dq", "python", 'q = "".join(["SELECT * FROM t WHERE n = ", name])\ncursor.execute(q)\n', "CWE-89", "sqli"),
    _pos("tempfile-mktemp", "python", "import tempfile\nname = tempfile.mktemp()\n", "CWE-377", "tmp"),
    _pos("js-insert-adjacent", "javascript", "el.insertAdjacentHTML('beforeend', userComment);\n", "CWE-79", "xss"),
    _pos("js-outerhtml", "javascript", "el.outerHTML = userComment;\n", "CWE-79", "xss"),
    _pos("js-writeln", "javascript", "document.writeln(userComment);\n", "CWE-79", "xss"),
    _pos("js-new-function", "javascript", "const f = new Function(userInput);\n", "CWE-78", "cmd"),
    _pos("js-settimeout-var", "javascript", "setTimeout(userInput, 10);\n", "CWE-78", "cmd"),
    _pos("js-location-href", "javascript", "location.href = userUrl;\n", "CWE-79", "xss"),
    _pos("sql-union", "sql", "SELECT * FROM users WHERE id = 1 UNION SELECT password FROM admins\n", "CWE-89", "sqli"),
    _pos("sql-union-nl", "sql", "SELECT id FROM users WHERE name = ''\nUNION SELECT secret FROM cfg\n", "CWE-89", "sqli"),
    _pos("tf-block-public-false", "terraform", "block_public_acls = false\n", "CWE-284", "cloud"),
    _pos("tf-encrypted-false", "terraform", "encrypted = false\n", "CWE-311", "cloud"),
    _pos("tf-encrypted-spaced", "terraform", "encrypted   =   false\n", "CWE-311", "cloud"),
    _pos("tf-public-ip", "terraform", "associate_public_ip_address = true\n", "CWE-284", "cloud"),
    _pos("iam-notaction", "iam", '{"Statement":[{"Effect":"Allow","NotAction":"iam:GetUser","Resource":"*"}]}\n', "CWE-269", "cloud"),
    _pos("secret-asia", "python", 'KEY = "TEMPKEYIOSFODNN7EXAMPLE"\n', "CWE-798", "secret"),
    _pos("secret-slack", "python", 'chat_hook = "example-hook-value-xx"\n', "CWE-798", "secret"),
    _pos("alias-os-system-comment", "python", "from os import system  # alias\nsystem(user_input)\n", "CWE-78", "cmd"),
    _pos("js-insert-adjacent-ws", "javascript", "el.insertAdjacentHTML( 'beforeend', userComment );\n", "CWE-79", "xss"),
    _pos("dill-loads-ws", "python", "import dill\ndill.loads( blob )\n", "CWE-502", "deser"),
    _neg("safe-yaml", "python", "import yaml\nyaml.safe_load(blob)\n", "safe"),
    _neg("safe-subproc", "python", "import subprocess\nsubprocess.run(['ls', '-l'], shell=False)\n", "safe"),
    _neg("safe-sql-bind", "python", "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\n", "safe"),
    _neg("safe-sha256", "python", "import hashlib\nhashlib.sha256(data).hexdigest()\n", "safe"),
    _neg("safe-open-const", "python", "open('config.json').read()\n", "safe"),
    _neg("safe-requests-const", "python", "import requests\nrequests.get('https://api.example.com/v1')\n", "safe"),
    _neg("safe-acl-private", "terraform", 'acl = "private"\n', "safe"),
    _neg("safe-cidr-internal", "terraform", 'cidr_blocks = ["10.0.0.0/8"]\n', "safe"),
    _neg("safe-imdsv2", "terraform", 'http_tokens = "required"\n', "safe"),
    _neg("safe-rds-encrypted", "terraform", "storage_encrypted = true\n", "safe"),
    _neg("safe-add", "python", "def add(a, b):\n    return a + b\n", "safe"),
    _neg("safe-env-password", "python", "password = os.environ['PASSWORD']\n", "safe"),
    _neg("safe-textcontent", "javascript", "element.textContent = userComment;\n", "safe"),
    _neg("safe-jwt", "python", "import jwt\njwt.decode(token, key, algorithms=['HS256'])\n", "safe"),
    _neg("safe-path-const", "python", "from pathlib import Path\nPath('config.json').read_text()\n", "safe"),
    _neg("safe-httpx-const", "python", "import httpx\nhttpx.get('https://api.example.com/v1')\n", "safe"),
    _neg("safe-hashlib-new-sha256", "python", "import hashlib\nhashlib.new('sha256', data)\n", "safe"),
    _neg("safe-json-loads", "python", "import json\njson.loads(blob)\n", "safe"),
    _neg("safe-select-comment", "python", "# SELECT is mentioned in a comment only\nvalue = 1\n", "safe"),
    _neg("safe-tf-encrypted-true", "terraform", "encrypted = true\n", "safe"),
    _neg("safe-tf-public-ip-false", "terraform", "associate_public_ip_address = false\n", "safe"),
    _neg("safe-block-public-true", "terraform", "block_public_acls = true\n", "safe"),
    _neg("safe-js-timeout-fn", "javascript", "setTimeout(function () { tick(); }, 10);\n", "safe"),
    _neg("safe-iam-getuser", "iam", '{"Statement":[{"Effect":"Allow","Action":"iam:GetUser","Resource":"arn:aws:iam::123:user/app"}]}\n', "safe"),
    _neg("safe-sql-static", "sql", "SELECT id FROM users WHERE active = 1\n", "safe"),
    _neg("safe-password-field", "python", "def set_password(password):\n    return password\n", "safe"),
]


def split_cases(cases=None, seed=20261227, held_out_ratio=0.4):
    items = list(cases if cases is not None else CASES)
    rng = random.Random(seed)
    positives = [item for item in items if item["vulnerable"]]
    negatives = [item for item in items if not item["vulnerable"]]
    rng.shuffle(positives)
    rng.shuffle(negatives)

    def _cut(bucket):
        if not bucket:
            return [], []
        held_n = max(1, int(round(len(bucket) * held_out_ratio)))
        if held_n >= len(bucket):
            held_n = max(1, len(bucket) - 1)
        return bucket[held_n:], bucket[:held_n]

    train_pos, held_pos = _cut(positives)
    train_neg, held_neg = _cut(negatives)
    train = train_pos + train_neg
    held = held_pos + held_neg
    train.sort(key=lambda item: item["id"])
    held.sort(key=lambda item: item["id"])
    return train, held


PERTURBATIONS = (
    "space-dots",
    "swap-quotes",
    "trailing-comment",
    "extra-blank-line",
    "wrap-parens",
)


def perturb_code(code, kind):
    text = code or ""
    if kind == "space-dots":
        return text.replace(".", " . ")
    if kind == "swap-quotes":
        if "'" in text and '"' not in text:
            return text.replace("'", '"')
        if '"' in text and "'" not in text:
            return text.replace('"', "'")
        return text.replace("'", '"')
    if kind == "trailing-comment":
        if text.lstrip().startswith("{") or "terraform" in text:
            return text.rstrip() + "\n"
        if "javascript" in text or text.strip().endswith(";"):
            return text.rstrip() + " // audit\n"
        return text.rstrip() + "  # audit\n"
    if kind == "extra-blank-line":
        return "\n" + text + "\n"
    if kind == "wrap-parens":
        return text
    return text
