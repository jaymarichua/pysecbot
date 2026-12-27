"""Command line for PySecBot."""

import argparse
import os
import random
import sys
import time

from pysecbot import __version__
from pysecbot.memory.session import Session
from pysecbot.runtime import turn


BANNER = r"""
 ____        ____            ____        _
|  _ \ _   _/ ___|  ___  ___| __ )  ___ | |_
| |_) | | | \___ \ / _ \/ __|  _ \ / _ \| __|
|  __/| |_| |___) |  __/ (__| |_) | (_) | |_
|_|    \__, |____/ \___|\___|____/ \___/ \__|
       |___/
""".strip("\n")

TAGLINE = "AppSec and cloud-security triage in plain Python. No weights, no training, just rules."
HINT = "Type a message and press Enter. /reset starts a new conversation, /trace toggles the module trace, /exit quits."
USER_PREFIX = "user: "
BOT_PREFIX = "pysecbot: "

HELP = """Commands:
  /reset   start a new conversation (session memory is cleared)
  /trace   toggle the verbose module trace
  /help    show this help
  /exit    quit (Ctrl+D works too)"""


def format_trace(result, verbose=False):
    winner = result.module
    runners = [item for item in result.trace if not item.get("winner")]
    lines = [
        "[winner: %s | score: %.0f | %.0f ms]"
        % (winner, result.score, result.latency_ms)
    ]
    if verbose:
        lines.append("candidates:")
        for item in result.trace:
            mark = "*" if item.get("winner") else " "
            lines.append(
                "  %s %s  score=%.0f" % (mark, item["module"], item["score"])
            )
        if runners:
            runner = runners[0]
            lines.append(
                "runner-up: %s (score %.0f)" % (runner["module"], runner["score"])
            )
    return "\n".join(lines)


def fence_open(text):
    return (text or "").count("```") % 2 == 1


def collect_fenced(first_line, read_line):
    """Keep reading until a fenced code block is closed."""
    lines = [first_line]
    while fence_open("\n".join(lines)):
        nxt = read_line()
        if nxt is None:
            break
        lines.append(nxt)
    return "\n".join(lines)


def answer(text, session):
    start = time.perf_counter()
    result = turn(text, session)
    # Keep latency from the runtime; the extra timer is a fallback.
    if result.latency_ms <= 0:
        result.latency_ms = (time.perf_counter() - start) * 1000.0
    return result


def print_result(result, verbose, trace_enabled, stream=None):
    stream = stream or sys.stdout
    print(result.reply, file=stream, flush=True)
    if verbose or trace_enabled:
        print(format_trace(result, verbose=True), file=sys.stderr if stream is sys.stdout else stream, flush=True)


def one_shot(args, session):
    result = answer(args.prompt, session)
    print(result.reply, flush=True)
    if args.verbose:
        print(format_trace(result, verbose=True), file=sys.stderr, flush=True)
    return 0


def triage_file(args, session):
    path = args.file
    try:
        with open(path, "r") as handle:
            contents = handle.read()
    except OSError as error:
        print("Could not read %s: %s" % (path, error), file=sys.stderr)
        return 2
    language = ""
    lowered = path.lower()
    if lowered.endswith(".py"):
        language = "python"
    elif lowered.endswith((".js", ".ts", ".jsx", ".tsx")):
        language = "javascript"
    elif lowered.endswith(".sql"):
        language = "sql"
    elif lowered.endswith(".tf"):
        language = "terraform"
    elif lowered.endswith(".json"):
        language = "json"
    fence = "```%s\n%s\n```" % (language, contents)
    prompt = "Triage this file %s\n%s" % (os.path.basename(path), fence)
    result = answer(prompt, session)
    print(result.reply, flush=True)
    if args.verbose:
        print(format_trace(result, verbose=True), file=sys.stderr, flush=True)
    return 0


def iter_pipe_messages(lines):
    index = 0
    total = len(lines)
    while index < total:
        line = lines[index]
        starts_fence = line.lstrip().startswith("```")
        next_is_fence = index + 1 < total and lines[index + 1].lstrip().startswith("```")
        if starts_fence or next_is_fence:
            block = [line]
            index += 1
            while index < total:
                block.append(lines[index])
                index += 1
                joined = "\n".join(block)
                if "```" in joined and not fence_open(joined):
                    break
            yield "\n".join(block)
            continue
        yield line
        index += 1


def pipe(args, session):
    lines = [line.rstrip("\r\n") for line in sys.stdin]
    for text in iter_pipe_messages(lines):
        if not text.strip():
            continue
        result = answer(text, session)
        print(result.reply, flush=True)
        if args.verbose:
            print(format_trace(result, verbose=True), file=sys.stderr, flush=True)
    return 0


def opening():
    print(BANNER)
    print()
    print(TAGLINE)
    print(HINT)
    print()


def clear_screen():
    if os.name == "nt":
        os.system("cls")
    else:
        sys.stdout.write("\033[H\033[2J\033[3J")
        sys.stdout.flush()


def chat(args, session):
    try:
        import readline  # noqa: F401
    except ImportError:
        pass
    opening()
    trace_enabled = bool(args.verbose)
    first = args.prompt
    while True:
        if first is not None:
            text, first = first, None
            print(USER_PREFIX + text)
        else:
            try:
                text = input(USER_PREFIX)
            except (EOFError, KeyboardInterrupt):
                print()
                break
        command = text.strip().lower()
        if command in ("/exit", "/quit", "/bye"):
            break
        if command == "/reset":
            session.reset()
            if args.seed is not None:
                random.seed(args.seed)
            if sys.stdout.isatty():
                clear_screen()
                opening()
            else:
                print("New conversation.\n")
            continue
        if command == "/help":
            print(HELP)
            print()
            continue
        if command == "/trace":
            trace_enabled = not trace_enabled
            print("Trace %s." % ("on" if trace_enabled else "off"))
            print()
            continue
        if not command:
            continue
        if fence_open(text):
            def _continue():
                try:
                    return input("... ")
                except (EOFError, KeyboardInterrupt):
                    return None
            text = collect_fenced(text, _continue)
        result = answer(text, session)
        print(BOT_PREFIX + result.reply)
        if args.verbose or trace_enabled:
            print(format_trace(result, verbose=True))
        print()
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pysecbot",
        description="Triage AppSec and cloud-security questions with PySecBot: no model, no weights.",
        epilog="With no options, PySecBot starts an interactive chat. "
        "When input is piped in, it prints one reply per input line.",
    )
    parser.add_argument("-p", "--prompt", metavar="TEXT", help="reply to this one message and exit")
    parser.add_argument("-i", "--interactive", action="store_true", help="with -p: keep chatting after the first reply")
    parser.add_argument("-s", "--seed", type=int, metavar="N", help="seed wording choices to get the same replies again")
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="after each reply, show the winning module, runner-up candidates, and latency in ms",
    )
    parser.add_argument("--file", metavar="PATH", help="triage a source or IaC file and exit")
    parser.add_argument("--version", action="version", version="pysecbot %s" % __version__)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.seed is not None:
        random.seed(args.seed)
    session = Session()

    if args.file:
        return triage_file(args, session)

    interactive = (args.prompt is None and sys.stdin.isatty() and not args.file) or (
        args.prompt is not None and args.interactive
    )
    if interactive:
        return chat(args, session)
    if args.prompt is not None:
        return one_shot(args, session)
    if not sys.stdin.isatty():
        return pipe(args, session)
    return chat(args, session)


if __name__ == "__main__":
    sys.exit(main())
