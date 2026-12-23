import argparse
import json
import os
import subprocess
import sys
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

from aigate.agents import run_agent, tag_commits
from aigate.gate import SIGNOFFS, run_gate, staged_signoffs, state_file
from aigate.history import record_checks, stage_records
from aigate.report import build_report
from aigate.sections import find_sections
from aigate.serve import serve

HOOK_CMD = "python -m aigate.trace_hook"
ICON = {"ai": "AI     ", "mixed": "MIXED  ", "unknown": "untagged"}
TAG = {"red": "[red bold]PROBLEM [/]", "yellow": "[yellow]warn    [/]", "reviewed": "[green]reviewed[/]"}
PRECOMMIT_CONFIG = """\
repos:
  - repo: local
    hooks:
      - id: aigate
        name: aigate (AI code passports)
        entry: python -m aigate.cli check
        language: system
        pass_filenames: false
        always_run: true
        verbose: true  # show what was found even though nothing is blocked
"""


def install_claude_hook(repo):
    """Register the tagging hook in <repo>/.claude/settings.json, keeping existing settings."""
    settings = repo / ".claude" / "settings.json"
    data = json.loads(settings.read_text(encoding="utf-8")) if settings.exists() else {}
    post = data.setdefault("hooks", {}).setdefault("PostToolUse", [])
    if any(h.get("command") == HOOK_CMD for e in post for h in e.get("hooks", [])):
        return "Claude Code tagging hook: already installed"
    post.append({"matcher": "Write|Edit|MultiEdit",
                 "hooks": [{"type": "command", "command": HOOK_CMD}]})
    settings.parent.mkdir(exist_ok=True)
    settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return f"Claude Code tagging hook: installed in {settings}"


def install_git_hook(repo):
    """Add the gate to .pre-commit-config.yaml and install it as the git pre-commit hook."""
    cfg = repo / ".pre-commit-config.yaml"
    if not cfg.exists():
        cfg.write_text(PRECOMMIT_CONFIG, encoding="utf-8")
    elif "aigate.cli check" not in cfg.read_text(encoding="utf-8"):
        # shortcut: no YAML library, so we don't merge into an existing config automatically
        return (f"Commit gate: {cfg} already exists. Add this hook to it, then run "
                f"'pre-commit install':\n{PRECOMMIT_CONFIG}")
    r = subprocess.run([sys.executable, "-m", "pre_commit", "install"], cwd=repo,
                       capture_output=True, text=True)
    if r.returncode != 0:
        return f"Commit gate: config written, but 'pre-commit install' failed: {(r.stderr or r.stdout).strip()}"
    return "Commit gate: installed (runs on every git commit)"


def cmd_init(args):
    repo = Path(args.repo)
    print(install_claude_hook(repo))
    print(install_git_hook(repo))
    return 0


def cmd_run(args):
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        raise RuntimeError("add the agent's command, for example: aigate run -- codex exec \"fix the login bug\"")
    code, name, files = run_agent(args.repo, command, args.name)
    print(f"\naigate: tagged {files} file(s) as written by {name}.", file=sys.stderr)
    return code


def find_signed_commits(repo):
    counts = tag_commits(repo)
    if counts:
        print("Found new commits signed by AI agents: "
              + ", ".join(f"{n} by {name}" for name, n in sorted(counts.items())), file=sys.stderr)


def cmd_sections(args):
    sections = find_sections(args.repo)
    if args.json:
        print(json.dumps(sections, indent=2))
        return 0
    if not sections:
        print("No staged changes.")
        return 0
    for s in sections:
        print(f"{ICON[s['contributor']]}  {s['path']}:{s['start_line']}-{s['end_line']}  {s['name'] or ''}")
    ai = sum(s["contributor"] != "unknown" for s in sections)
    print(f"\n{ai} of {len(sections)} staged sections contain AI-written code.")
    return 0


def cmd_check(args):
    if args.all:
        find_signed_commits(args.repo)
        print("Checking all AI-written code. The first run can take minutes; unchanged code is quick after that.",
              file=sys.stderr)
    sections, findings = run_gate(args.repo, everything=args.all)
    red = [f for f in findings if f["severity"] == "red"]
    if args.all:
        saved = record_checks(args.repo, sections, findings)
    elif os.environ.get("PRE_COMMIT") and not (red and args.strict):  # set by pre-commit: this is a real commit
        record_checks(args.repo, sections, findings)
        stage_records(args.repo)
    failed = 1 if red and args.strict else 0
    if args.json:
        print(json.dumps({"sections": [{k: v for k, v in s.items() if k != "lines"} for s in sections],
                          "findings": findings, "blocked": bool(failed)}, indent=2))
        return failed

    from rich.console import Console
    from rich.markup import escape  # file names and AI text may contain [brackets]
    con = Console(highlight=False, soft_wrap=True)
    written = [s for s in sections if s["contributor"] != "unknown"]
    con.print(f"\n[bold]aigate[/]  {len(sections)} {'' if args.all else 'staged '}sections, "
              f"{len(written)} AI-written or mixed")
    for s in [] if args.all else written:  # the whole project is too long to list, the report shows it
        con.print(f"  {ICON[s['contributor']]} {escape(s['path'])}:{s['start_line']}-{s['end_line']}"
                  + escape(f"  {s['name'] or ''}" + (f"  {s['label']}" if s.get("label") else "")))
    for f in findings:
        where = escape(f["path"] or "") + (f":{f['line']}" if f["line"] else "")
        con.print(f"\n{TAG[f['severity']]}  {where}  [dim]{f['layer']}/{f['rule']}[/]"
                  + (f"  id {f['id']}" if args.strict and f["severity"] == "red" and f["id"] else ""))
        con.print("          " + escape(f["message"]))
        if f.get("explain"):
            con.print("          Why: " + escape(f["explain"]))
        if f["severity"] == "reviewed":
            con.print(escape(f"          Accepted by {f['signoff']['reviewer']}: {f['signoff']['reason']}"))
        elif f.get("fix"):
            con.print("          Fix: " + escape(f["fix"]))
    warnings = sum(f["severity"] == "yellow" for f in findings)
    if args.all:
        if not written:
            con.print("\nNo AI-written code is recorded in this project.\n")
        elif saved is None:
            con.print("\n[yellow bold]Not saved:[/] a check did not run (see above). Fix that and run this again.\n")
        else:
            con.print(f"\n[bold]Saved.[/] {saved['checked']} checked, {saved['warned']} with warnings, "
                      f"{saved['signed']} signed off, [red bold]{saved['blocked']} with a problem[/].\n"
                      "See them all: python -m aigate.cli open\n")
        return failed or int(bool(written) and saved is None)
    if failed:
        con.print(f"\n[red bold]Commit blocked:[/] {len(red)} problem(s). Fix them, or if you checked one and "
                  "accept it:\n  python -m aigate.cli reviewed <id> --reason \"why it is safe\"\n")
        return 1
    parts = [f"{len(red)} possible problem(s)"] * bool(red) + [f"{warnings} warning(s)"] * bool(warnings)
    con.print(f"\n[bold]Not blocked.[/] {' and '.join(parts) or 'Nothing found'}. "
              f"{len(written)} AI-written piece(s) here can be reviewed by anyone:\n  python -m aigate.cli open\n")
    return 0


def last_check(repo):
    try:
        return json.loads(state_file(repo, "aigate-last.json").read_text(encoding="utf-8"))
    except OSError:
        raise RuntimeError("no check has run here yet. Run 'python -m aigate.cli check' first.") from None


def cmd_reviewed(args):
    """Record that a person accepts a blocking finding. Stored in the repo and committed with the code."""
    f = next((f for f in last_check(args.repo)["findings"]
              if f["id"] == args.id and f["severity"] == "red"), None)
    if not f:
        raise RuntimeError(f"no blocking finding with id '{args.id}' in the last check.")
    if not args.reason.strip():
        raise RuntimeError("--reason cannot be empty.")
    # Agents normally run commands without a terminal, so this stops them approving their own code.
    # Both ends are checked because Windows reports an empty stdin (NUL) as a terminal.
    # shortcut: an agent that fakes a terminal gets through, require sign-off in CI if that matters
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise RuntimeError("sign-off needs a person at a terminal. Run this command yourself.")
    print(f"{f['path']}" + (f":{f['line']}" if f["line"] else "") + f"  {f['layer']}/{f['rule']}")
    print(f.get("explain") or f["message"])
    if input("You checked this and accept the risk? Type yes: ").strip().lower() != "yes":
        print("Not signed off.")
        return 1
    signoffs = staged_signoffs(args.repo)
    who = subprocess.run(["git", "config", "user.name"], cwd=args.repo, capture_output=True, text=True,
                         encoding="utf-8").stdout.strip()
    signoffs[f["id"]] = {"id": f["id"], "path": f["path"], "line": f["line"],
                         "rule": f"{f['layer']}/{f['rule']}", "problem": f.get("explain") or f["message"],
                         "reviewer": who or "unknown", "reason": args.reason.strip(),
                         "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    path = Path(args.repo) / SIGNOFFS
    path.write_text(json.dumps(list(signoffs.values()), indent=2) + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "--", SIGNOFFS], cwd=args.repo, check=True, capture_output=True)
    print(f"Signed off by {who}. Commit again.")
    return 0


def cmd_report(args):
    find_signed_commits(args.repo)
    out = state_file(args.repo, "aigate-report.html").resolve()
    out.write_text(build_report(args.repo), encoding="utf-8")
    print(f"Report: {out}")
    if not args.no_open:
        webbrowser.open(out.as_uri())
    return 0


def cmd_open(args):
    # Agents normally run commands without a terminal, so this keeps them from pressing the review buttons.
    # shortcut: an agent that fakes a terminal gets through, require signed reviews if that matters
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise RuntimeError("the review page needs a person at a terminal. Run this command yourself, "
                           "or use 'report' for a read-only page.")
    find_signed_commits(args.repo)
    serve(args.repo)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="aigate", description="A passport for every piece of AI-written code.")
    p.add_argument("--repo", default=".", help="repository path (default: current folder)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="install the Claude Code tagging hook and the git commit gate")
    a = sub.add_parser("run", help="run any AI agent and tag everything it writes")
    a.add_argument("--as", dest="name", help="agent name for the passport (default: the command's name)")
    a.add_argument("command", nargs=argparse.REMAINDER, help="-- followed by the agent's command")
    s = sub.add_parser("sections", help="list staged sections and who wrote them")
    s.add_argument("--json", action="store_true")
    c = sub.add_parser("check", help="check staged changes and record the result; blocks nothing unless --strict")
    c.add_argument("--strict", action="store_true", help="exit 1 if a problem is found, which blocks the commit")
    c.add_argument("--json", action="store_true")
    c.add_argument("--all", action="store_true",
                   help="check all AI-written code in the project, not just staged changes")
    r = sub.add_parser("reviewed", help="sign off a blocking finding after checking it yourself")
    r.add_argument("id", help="the id shown next to BLOCK")
    r.add_argument("--reason", required=True)
    sub.add_parser("open", help="open the page to browse and review all AI-written code")
    h = sub.add_parser("report", help="save the same page as one read-only file to share")
    h.add_argument("--no-open", action="store_true")
    args = p.parse_args(argv)
    sys.stdout.reconfigure(errors="replace")  # AI text may hold characters a Windows console cannot print
    try:
        return {"init": cmd_init, "run": cmd_run, "sections": cmd_sections, "check": cmd_check,
                "reviewed": cmd_reviewed, "open": cmd_open, "report": cmd_report}[args.cmd](args)
    except RuntimeError as e:
        print(f"aigate: {e}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
