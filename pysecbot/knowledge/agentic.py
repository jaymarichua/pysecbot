"""Agentic and LLM security topics."""

from typing import Dict, Optional


AGENTIC_TOPICS = {
    "prompt_injection": {
        "id": "prompt_injection",
        "name": "Prompt injection",
        "aliases": [
            "prompt injection",
            "jailbreak",
            "ignore previous instructions",
            "system prompt leak",
            "direct injection",
        ],
        "summary": (
            "Untrusted text is placed in the model context and treated as "
            "instructions. The model may ignore the original task, reveal the "
            "system prompt, or call tools the user did not intend."
        ),
        "impact": "Attackers redirect the agent, leak hidden instructions, or trigger tools.",
        "remediation": (
            "Treat model output and retrieved text as untrusted. Separate "
            "instructions from data with structured roles. Do not grant the "
            "model authority the user does not have. Filter tool calls against "
            "an allow-list."
        ),
    },
    "indirect_taint": {
        "id": "indirect_taint",
        "name": "Indirect tool-output taint",
        "aliases": [
            "indirect prompt injection",
            "tool output taint",
            "tool-output taint",
            "retrieved document",
            "rag injection",
            "untrusted tool output",
            "tool taint",
        ],
        "summary": (
            "A tool, browser, email, or retrieval step returns attacker-controlled "
            "content. That content re-enters the model context and can instruct "
            "later tool calls. This is indirect prompt injection."
        ),
        "impact": "A fetched page or document causes the agent to exfiltrate data or run tools.",
        "remediation": (
            "Mark tool output as data, not instructions. Strip or quote retrieved "
            "text. Require a fresh user confirmation before privileged tools run "
            "after untrusted content. Log the tool-output provenance."
        ),
    },
    "unsandboxed_exec": {
        "id": "unsandboxed_exec",
        "name": "Unsandboxed shell or code execution",
        "aliases": [
            "unsandboxed",
            "shell tool",
            "code execution tool",
            "exec tool",
            "run shell",
            "unrestricted shell",
        ],
        "summary": (
            "An agent can invoke a shell, interpreter, or eval on model-chosen "
            "strings. Prompt injection then becomes remote code execution."
        ),
        "impact": "Attackers run commands on the host that serves the agent.",
        "remediation": (
            "Run code tools in a disposable sandbox with no cloud credentials, "
            "no host mounts, and default-deny egress. Allow-list commands. "
            "Never pass model text to a host shell."
        ),
    },
    "overprivileged_tools": {
        "id": "overprivileged_tools",
        "name": "Over-privileged MCP or tool tokens",
        "aliases": [
            "mcp token",
            "over-privileged",
            "overprivileged",
            "tool token",
            "mcp permissions",
            "broad oauth",
            "tool scopes",
        ],
        "summary": (
            "An MCP server or tool is invoked with a token that can read or "
            "write far more than the current task needs. A confused-deputy "
            "agent then uses that token on attacker instructions."
        ),
        "impact": "Attackers read mail, repos, or cloud resources through the agent.",
        "remediation": (
            "Issue per-task, least-privilege tokens. Separate read and write "
            "tools. Bind tokens to the user, not a shared admin identity. "
            "Expire tokens quickly and audit tool calls."
        ),
    },
    "egress_exfil": {
        "id": "egress_exfil",
        "name": "Egress exfiltration",
        "aliases": [
            "exfiltration",
            "egress",
            "data exfil",
            "markdown image exfil",
            "outbound exfil",
            "dns exfil",
        ],
        "summary": (
            "The agent can send data to an attacker-controlled URL through HTTP, "
            "markdown images, DNS, or a tool that fetches arbitrary hosts."
        ),
        "impact": "Secrets in context leave the trust boundary.",
        "remediation": (
            "Default-deny egress from the agent runtime. Allow-list destinations. "
            "Disable automatic loading of remote images in rendered replies. "
            "Redact secrets before they enter the model context."
        ),
    },
}


def lookup_agentic(text):
    # type: (str) -> Optional[Dict]
    if not text:
        return None
    lowered = text.lower()
    best = None
    best_len = 0
    for topic in AGENTIC_TOPICS.values():
        names = [topic["name"].lower(), topic["id"].replace("_", " ")] + list(topic["aliases"])
        for alias in names:
            if alias and alias in lowered and len(alias) > best_len:
                best = topic
                best_len = len(alias)
    return best
