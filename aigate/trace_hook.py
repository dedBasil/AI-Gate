"""Claude Code PostToolUse hook: record which lines the AI just wrote as an Agent Trace record.

Claude Code pipes a JSON event on stdin after every Write/Edit/MultiEdit.
We find the written text in the file, and save its line range plus per-line
hashes to .ai-trace/<id>.json (Agent Trace v0.1.0 format, https://agent-trace.dev).
This hook must never break Claude: any failure exits 0 silently.
"""
import json
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from aigate.common import TRACE_DIR, line_hash, short_hash


def written_snippets(tool_name, tool_input):
    if tool_name == "Write":
        return [tool_input.get("content", "")]
    if tool_name == "Edit":
        return [tool_input.get("new_string", "")]
    if tool_name == "MultiEdit":
        return [e.get("new_string", "") for e in tool_input.get("edits", [])]
    return []


def git(args, cwd):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8")
    return r.stdout.strip() if r.returncode == 0 else None


def model_name(event):
    """The model that made this edit: the last one named in Claude Code's session log, or None."""
    try:
        with open(event["transcript_path"], "rb") as f:
            f.seek(max(0, f.seek(0, 2) - 500_000))
            names = re.findall(rb'"model":\s*"([\w.:/-]+)"', f.read())
        return names[-1].decode() if names else None
    except (OSError, KeyError, TypeError):
        return None


def build_record(event):
    """Return (repo_root, record) or None if there is nothing to record."""
    tool_input = event.get("tool_input") or {}
    path = Path(tool_input.get("file_path", ""))
    if not path.is_file():
        return None
    root = git(["rev-parse", "--show-toplevel"], cwd=path.parent)
    if not root:
        return None  # not in a git repo
    root = Path(root)
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    if rel.startswith(TRACE_DIR + "/"):
        return None

    text = path.read_text(encoding="utf-8", errors="replace")  # CRLF -> \n
    lines = text.split("\n")
    ranges, hashes = [], []
    for snip in written_snippets(event.get("tool_name"), tool_input):
        snip = snip.replace("\r\n", "\n")
        if not snip.strip():
            continue
        # The AI wrote these lines, wherever they are now, so they are always recorded as AI-written.
        hashes += [line_hash(l) for l in snip.split("\n") if l.strip()]
        idx = text.find(snip)
        if idx < 0:
            continue  # file changed again before we ran; don't guess a line range
        start = text.count("\n", 0, idx) + 1
        end = start + snip.rstrip("\n").count("\n")
        body = lines[start - 1:end]
        ranges.append({"start_line": start, "end_line": end,
                       "content_hash": "sha1:" + short_hash("\n".join(body))})
        hashes += [line_hash(l) for l in body if l.strip()]  # an edit can start or end mid-line
    if not hashes:
        return None

    record = {
        "version": "0.1.0",
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": {"name": "claude-code"},
        "files": [{
            "path": rel,
            "conversations": [{"contributor": {"type": "ai"}, "ranges": ranges}],
        }],
        # Line numbers go stale as the file changes; these hashes let the gate
        # recognise the same lines later, wherever they moved.
        "metadata": {"dev.aigate": {"session_id": event.get("session_id"), "model": model_name(event),
                                    "line_hashes": sorted(set(hashes))}},
    }
    head = git(["rev-parse", "HEAD"], cwd=root)
    if head:
        record["vcs"] = {"type": "git", "revision": head}
    return root, record


def main():
    try:
        result = build_record(json.load(sys.stdin.buffer))  # bytes: Windows would decode text as cp1252, not UTF-8
        if result:
            root, record = result
            out = root / TRACE_DIR
            out.mkdir(exist_ok=True)
            name = f"{record['timestamp'][:19].replace(':', '')}-{record['id'][:8]}.json"
            (out / name).write_text(json.dumps(record, indent=2), encoding="utf-8")
    except Exception as e:  # never block the agent over bookkeeping
        print(f"aigate trace hook: {e}", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
