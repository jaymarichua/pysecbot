"""Gradio Space for PySecBot."""

import os
import sys

import gradio as gr

ROOT = os.path.dirname(os.path.abspath(__file__))
PARENT = os.path.dirname(ROOT)
for path in (ROOT, PARENT):
    if path not in sys.path:
        sys.path.insert(0, path)

from pysecbot.memory.session import Session
from pysecbot.runtime import turn


EXAMPLES = {
    "SQLi snippet": (
        "Is this vulnerable?\n"
        "```python\n"
        "user_id = request.args.get(\"id\")\n"
        "query = f\"SELECT * FROM users WHERE id = {user_id}\"\n"
        "cursor.execute(query)\n"
        "```"
    ),
    "AWS IAM PassRole JSON": (
        "Review this IAM policy:\n"
        "```json\n"
        "{\n"
        '  "Version": "2012-10-17",\n'
        '  "Statement": [\n'
        "    {\n"
        '      "Effect": "Allow",\n'
        '      "Action": ["iam:PassRole", "lambda:CreateFunction"],\n'
        '      "Resource": "*"\n'
        "    }\n"
        "  ]\n"
        "}\n"
        "```"
    ),
    "Agentic tool-taint": (
        "Can a retrieved document cause indirect prompt injection via tool output taint?"
    ),
    "Multi-turn follow-up": "how do I fix it?",
}


def _format_trace(result):
    lines = [
        "winner: %s" % result.module,
        "score: %.0f" % result.score,
        "latency_ms: %.1f" % result.latency_ms,
        "",
        "candidates:",
    ]
    for item in result.trace:
        mark = "*" if item.get("winner") else " "
        lines.append("%s %s  score=%.0f" % (mark, item["module"], item["score"]))
    runners = [item for item in result.trace if not item.get("winner")]
    if runners:
        lines.append("")
        lines.append("runner-up: %s (score %.0f)" % (runners[0]["module"], runners[0]["score"]))
    return "\n".join(lines)


def _gradio_major():
    try:
        return int(str(gr.__version__).split(".")[0])
    except (TypeError, ValueError):
        return 4


def _append_history(history, user_text, bot_text):
    history = list(history or [])
    use_messages = False
    if history:
        use_messages = isinstance(history[0], dict)
    else:
        use_messages = _gradio_major() >= 5
    if use_messages:
        history.append({"role": "user", "content": user_text})
        history.append({"role": "assistant", "content": bot_text})
    else:
        history.append((user_text, bot_text))
    return history


def respond(message, history, session_state):
    history = list(history or [])
    session = session_state if isinstance(session_state, Session) else Session()
    text = (message or "").strip()
    if not text:
        return history, session, "", ""
    if text.lower() == "/reset":
        session = Session()
        history = []
        return history, session, "Session reset.", "No trace."
    result = turn(text, session)
    history = _append_history(history, text, result.reply)
    return history, session, "", _format_trace(result)


def build_ui():
    with gr.Blocks(title="PySecBot") as demo:
        gr.Markdown("# PySecBot\nRule-based AppSec and cloud-security triage. No weights, no training, just rules.")
        session_state = gr.State(Session())
        with gr.Row():
            with gr.Column(scale=3):
                chatbot = gr.Chatbot(label="Triage", height=420)
                message = gr.Textbox(label="Message", lines=8, placeholder="Paste a snippet or ask about a CWE, IAM policy, or agent tool.")
                with gr.Row():
                    send = gr.Button("Send", variant="primary")
                    reset = gr.Button("Reset")
                gr.Markdown("Preset examples")
                with gr.Row():
                    btn_sqli = gr.Button("SQLi snippet")
                    btn_iam = gr.Button("AWS IAM PassRole JSON")
                    btn_agent = gr.Button("Agentic tool-taint")
                    btn_follow = gr.Button("Multi-turn follow-up")
            with gr.Column(scale=2):
                trace = gr.Textbox(label="Arbiter Trace", lines=24)
        send.click(respond, inputs=[message, chatbot, session_state], outputs=[chatbot, session_state, message, trace])
        message.submit(respond, inputs=[message, chatbot, session_state], outputs=[chatbot, session_state, message, trace])
        reset.click(lambda: ([], Session(), "", "Session reset."), outputs=[chatbot, session_state, message, trace])
        btn_sqli.click(lambda: EXAMPLES["SQLi snippet"], outputs=[message])
        btn_iam.click(lambda: EXAMPLES["AWS IAM PassRole JSON"], outputs=[message])
        btn_agent.click(lambda: EXAMPLES["Agentic tool-taint"], outputs=[message])
        btn_follow.click(lambda: EXAMPLES["Multi-turn follow-up"], outputs=[message])
    return demo


demo = build_ui()

if __name__ == "__main__":
    demo.launch()
