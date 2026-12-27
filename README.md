# PySecBot

PySecBot is a rule-based AppSec and cloud-security triage bot. It uses the Python standard library only: no model weights, no training, and no third-party packages in the core bot.

Each turn, specialist modules propose a scored reply. An arbiter selects the winner and keeps the full candidate trace.

## Quickstart

PySecBot needs Python 3.8 or newer.

```sh
git clone <this-repository>
cd pysecbot
python -m pysecbot
```

That starts an interactive session:

```text
 ____        ____            ____        _
|  _ \ _   _/ ___|  ___  ___| __ )  ___ | |_
| |_) | | | \___ \ / _ \/ __|  _ \ / _ \| __|
|  __/| |_| |___) |  __/ (__| |_) | (_) | |_
|_|    \__, |____/ \___|\___|____/ \___/ \__|
       |___/

AppSec and cloud-security triage in plain Python. No weights, no training, just rules.
Type a message and press Enter. /reset starts a new conversation, /trace toggles the module trace, /exit quits.

user: hello
pysecbot: PySecBot ready. Paste a snippet, name a CWE, or ask about IAM, cloud misconfig, or agent tool security.

user: What is CWE-89?
pysecbot: CWE-89: SQL Injection. Untrusted data is concatenated into a SQL statement. The database parses the data as SQL syntax rather than as a value. Impact: Attackers read or modify database rows, bypass authentication, or execute further SQL. Remediation: Use parameterized queries or bound ORM APIs. Never interpolate user input into SQL with f-strings, %, format, or concatenation. Example: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)).

user: ```python
... user_id = request.args.get("id")
... query = f"SELECT * FROM users WHERE id = {user_id}"
... cursor.execute(query)
... ```
pysecbot: Found 1 issue(s) in the python snippet. 1. SQL injection via f-string (CWE-89, critical). Evidence: SELECT * FROM users WHERE id = {expr}. Remediation: Use a parameterized query instead of interpolating values into SQL.

user: how do I fix it?
pysecbot: Remediation for CWE-89 (SQL Injection): Use parameterized queries or bound ORM APIs. Never interpolate user input into SQL with f-strings, %, format, or concatenation. Example: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)).

user: We use Python, FastAPI, AWS, and Postgres
pysecbot: Recorded stack for this session: python, fastapi, aws, postgres.

user: what stack am I using?
pysecbot: Stack recorded in this session: python, fastapi, aws, postgres.
```

`/reset` starts a new conversation. `/trace` toggles the module trace. `/exit` quits.

One-shot, file, and pipe modes:

```sh
python -m pysecbot -p "What is CWE-89?"
python -m pysecbot --file app.py
echo "What is CWE-79?" | python -m pysecbot
```

Install the console script with `pip install .`. The `pysecbot` command is then available on `PATH`.

## CLI options

| Option | What it does |
|---|---|
| `-p TEXT`, `--prompt TEXT` | reply to this one message and exit |
| `-i`, `--interactive` | with `-p`, keep chatting after the first reply |
| `-s N`, `--seed N` | fix wording choices so the same greeting is reused |
| `-v`, `--verbose` | after each reply, print the winning module, runner-up candidates, and latency in ms |
| `--file PATH` | triage a source or IaC file and exit |
| `--version` | print the version and exit |

When standard input is not a terminal, PySecBot prints one reply per message. A fenced code block is kept together as one message.

## Architecture

Every turn, each module in `pysecbot/modules/` may propose a `CandidateReply`. The arbiter (`pysecbot/modules/arbiter.py`) ranks candidates by score and returns the winner plus the competing trace.

| Part | Where | Lines |
|---|---|---:|
| Understanding engine: tokens, typos, slang, intent, entities, code blocks, and what "it" or "the previous snippet" refers to | `pysecbot/understanding/` | 700 |
| Memory store: stack, last snippet, last finding, conversation history | `pysecbot/memory/` | 118 |
| Knowledge base: CWE, cloud/IAM, and agentic-security tables | `pysecbot/knowledge/` | 706 |
| Response composer: finding format and the out-of-coverage fallback | `pysecbot/compose/` | 52 |
| Specialist modules, scanner, and arbiter | `pysecbot/modules/` | 1224 |
| CLI, runtime, and package entry points | `pysecbot/*.py` | 398 |

Covered CWE entries include CWE-89, CWE-79, CWE-78, CWE-22, CWE-918, CWE-502, CWE-798, CWE-287, CWE-347, CWE-611, CWE-352, CWE-327, and CWE-328. Cloud rules cover IAM wildcards, `iam:PassRole`, public buckets, IMDSv1, open security groups, unencrypted storage, and Terraform misconfig. Agentic rules cover prompt injection, tool-output taint, unsandboxed execution, over-privileged tool tokens, and egress exfiltration.

If a question is outside those rules, PySecBot says so. It does not invent CVE numbers or citations.

## Benchmark

`SecTriageBench` is a deterministic suite of 58 cases covering CWE lookup, snippet triage, cloud/IAM, agentic security, and multi-turn memory.

```sh
python -m pysecbot.bench
python -m pysecbot.bench --json
python -m pysecbot.bench --markdown
```

Captured score from this tree:

```text
SecTriageBench
id                           category     module           result
------------------------------------------------------------------------
greet-hello                  dialog       greeting_help    PASS
help-capabilities            dialog       greeting_help    PASS
fallback-capital             dialog       fallback         PASS
fallback-cve-honest          dialog       fallback         PASS
cwe-89-id                    cwe          cwe_lookup       PASS
cwe-79-xss                   cwe          cwe_lookup       PASS
cwe-78-command               cwe          cwe_lookup       PASS
cwe-22-path                  cwe          cwe_lookup       PASS
cwe-918-ssrf                 cwe          cwe_lookup       PASS
cwe-502-deser                cwe          cwe_lookup       PASS
cwe-798-secrets              cwe          cwe_lookup       PASS
cwe-287-auth                 cwe          cwe_lookup       PASS
cwe-347-jwt                  cwe          cwe_lookup       PASS
cwe-611-xxe                  cwe          cwe_lookup       PASS
cwe-352-csrf                 cwe          cwe_lookup       PASS
cwe-327-crypto               cwe          cwe_lookup       PASS
cwe-328-hash                 cwe          cwe_lookup       PASS
typo-sql-injecton            cwe          cwe_lookup       PASS
code-sqli-fstring            code         code_triage      PASS
code-sqli-concat             code         code_triage      PASS
code-os-system               code         code_triage      PASS
code-subprocess-shell        code         code_triage      PASS
code-pickle                  code         code_triage      PASS
code-yaml-load               code         code_triage      PASS
code-xss-innerhtml           code         code_triage      PASS
code-js-eval                 code         code_triage      PASS
code-md5                     code         code_triage      PASS
code-jwt-none                code         code_triage      PASS
code-ssrf-requests           code         code_triage      PASS
code-path-open               code         code_triage      PASS
code-xxe-parse               code         code_triage      PASS
code-hardcoded-password      code         code_triage      PASS
code-aws-key                 code         code_triage      PASS
code-sql-tautology           code         code_triage      PASS
code-iam-passrole            cloud        code_triage      PASS
code-iam-wildcard            cloud        code_triage      PASS
code-tf-public-s3            cloud        code_triage      PASS
code-tf-open-sg              cloud        code_triage      PASS
code-tf-imdsv1               cloud        code_triage      PASS
code-tf-rds-plain            cloud        code_triage      PASS
cloud-passrole-question      cloud        cloud_iam        PASS
cloud-public-s3-question     cloud        cloud_iam        PASS
cloud-imds-question          cloud        cloud_iam        PASS
cloud-sg-question            cloud        cloud_iam        PASS
cloud-unencrypted-rds        cloud        cloud_iam        PASS
agentic-prompt-injection     agentic      agentic_security PASS
agentic-tool-taint           agentic      agentic_security PASS
agentic-unsandboxed          agentic      agentic_security PASS
agentic-mcp-token            agentic      agentic_security PASS
agentic-egress               agentic      agentic_security PASS
memory-stack                 memory       memory_recall    PASS
coref-previous-snippet       memory       code_triage      PASS
coref-fix-it                 memory       remediation      PASS
remediate-cwe-79             memory       remediation      PASS
threat-model-stack           memory       threat_model     PASS
code-csrf-exempt             code         code_triage      PASS
code-clean-python            code         code_triage      PASS
recall-last-finding          memory       memory_recall    PASS
------------------------------------------------------------------------
Passed 58/58 (100.0%)
  agentic: 5/5
  cloud: 11/11
  code: 18/18
  cwe: 14/14
  dialog: 4/4
  memory: 6/6
```

## Tests

```sh
python -m unittest discover -s tests -v
```

The suite covers understanding, memory and coreference, each rule module, arbiter ranking, CLI flags, stdin piping, `--file`, SecTriageBench, the evolution harness, and `scripts/build_hf_space.py`.

## Rule evolution

`scripts/run_evolution.py` runs a seeded search over extra scanner rules, secret-length thresholds, severity weights, and adversarial input variants. Each iteration scores the candidate against SecTriageBench and a held-out stress split. A candidate is kept only when the held-out composite score rises and precision, false-positive rate, and bench pass rate do not regress.

The default budget is `--max-iterations 2000` with `--patience 300`. After the first held-out improvement, the loop stops once 300 further iterations produce no held-out gain.

```sh
python scripts/run_evolution.py --max-iterations 2000 --patience 300 --seed 20261227
```

The run writes `results/evolution_summary.json`, `results/evolution_curve.csv`, and SVG/PNG curves. The winning extra-rule set is stored in `pysecbot/evolution/champion.json` and loaded by the scanner.

Verified run with seed `20261227`:

| Metric | Start | End |
|---|---:|---:|
| Held-out composite | 0.7065 | 1.0000 |
| Train composite | 0.6081 | 0.6824 |
| Held-out precision | 1.0000 | 1.0000 |
| Held-out recall | 0.2105 | 1.0000 |
| Held-out FPR | 0.0000 | 0.0000 |
| SecTriageBench | 58/58 | 58/58 |

The loop stopped after 502 iterations in 9.1 seconds because held-out score last improved at iteration 202 and then stayed flat for 300 iterations. It kept 12 mutations, recorded 95 blind spots, closed 18 suite cases, and left 24 suite cases open. Train score stayed below held-out score because a candidate was kept only when the held-out composite rose.

## Hugging Face Space

`hf_space/` is a Gradio Space. The UI has a chat pane, preset buttons for a SQLi snippet, an AWS IAM PassRole policy, an agentic tool-taint question, and a multi-turn follow-up, plus an Arbiter Trace panel.

Run it from the repository root:

```sh
pip install -r hf_space/requirements.txt
python hf_space/app.py
```

Build a standalone Space directory for `git push` to Hugging Face:

```sh
python scripts/build_hf_space.py -o hf_space_build
```

The bundle contains `app.py`, `README.md` with Spaces frontmatter, `requirements.txt`, and a copy of `pysecbot/`.

## Layout

| Path | What it holds |
|---|---|
| `pysecbot/` | the bot, CLI, benchmark harness, and evolution package |
| `tests/` | `unittest` suite |
| `hf_space/` | Gradio Space sources |
| `scripts/build_hf_space.py` | packs a standalone Space directory |
| `scripts/run_evolution.py` | seeded rule evolution and stress test |
| `results/` | verified evolution summary, curve CSV, and plots |
| `LICENSE` | Apache License 2.0 |

## License

Apache License 2.0. See [LICENSE](LICENSE).
