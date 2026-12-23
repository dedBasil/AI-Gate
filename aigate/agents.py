"""Tag code from any AI agent, not only the ones with a hook of ours.

run_agent    snapshots the project before and after a command: whatever changed, that agent wrote.
tag_commits  reads the git history for commits that an agent signed or made itself. This covers cloud
             agents and code from before aigate was installed.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from aigate.common import TRACE_DIR, line_hash, short_hash, trace_hashes
from aigate.gate import SIGNOFFS, _git
from aigate.sections import parse_diff

# Who agents say they are in "Name <email>", as the commit's author or in a Co-authored-by line.
# Emails from github.com/block/aittributor and the bot accounts on GitHub, checked 2026-12-23.
AGENTS = [(name, re.compile(pattern, re.I)) for name, pattern in {
    "claude-code": r"<noreply@anthropic\.com>|<\d+\+claude\[bot\]@",
    "cursor": r"<cursoragent@cursor\.com>|<\d+\+cursor\[bot\]@",
    "copilot": r"<\d+\+copilot@users\.noreply\.github\.com>|copilot-swe-agent\[bot\]",
    "codex": r"<noreply@openai\.com>|<\d+\+openai-codex\[bot\]@",
    "devin": r"devin-ai-integration\[bot\]",
    "jules": r"google-labs-jules\[bot\]",
    "gemini-cli": r"<gemini-cli-agent@google\.com>|<\d+\+gemini-code-assist\[bot\]@",
    # Aider puts "(aider)" on the author only when it wrote the change. On the committer it may be a person's work.
    "aider": r"\(aider\) <|@aider\.chat>",
    "amp": r"<amp@ampcode\.com>",
    "goose": r"<opensource@block\.xyz>",
    "opencode": r"<noreply@opencode\.ai>",
    "windsurf": r"<noreply@codeium\.com>",
    "cline": r"<noreply@cline\.bot>",
    "amazon-q": r"<noreply@amazon\.com>",
}.items()]
GENERATED = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock",
             "uv.lock", "Pipfile.lock", "Cargo.lock", "composer.lock", "Gemfile.lock", "go.sum"}
DIFF = ("-U0", "--no-color", "--no-ext-diff")


def find_agent(identities):
    """(agent, model or None) for the first identity that belongs to a known agent, else None."""
    for who in identities:
        for name, pattern in AGENTS:
            if pattern.search(who):
                model = re.match(r"claude \w+ [\d.]+", who, re.I)  # "Claude Opus 4.6 (1M context) <...>"
                return name, model[0] if model else None
    return None


def _already_traced(blocks):
    """Paths whose lines were tagged while they were written, by trace records inside the same commit."""
    paths = set()
    for b in blocks:
        if re.fullmatch(re.escape(TRACE_DIR) + r"/[^/]+\.json", b["path"]):
            try:
                paths |= set(trace_hashes(json.loads("\n".join(b["lines"]))))
            except (ValueError, AttributeError, TypeError, KeyError):
                continue
    return paths


def write_trace(root, name, at, diff, tool, model, source, revision):
    """Save one Agent Trace record for the added lines of a diff. Returns the number of files in it."""
    files, hashes, blocks = {}, {}, parse_diff(diff)
    # Tags made during the writing are exact. A signature only says that the agent took part.
    skip = _already_traced(blocks) if source == "commit" else set()
    for b in blocks:
        path = b["path"]
        if path.startswith(TRACE_DIR + "/") or path == SIGNOFFS or Path(path).name in GENERATED or path in skip:
            continue
        found = [line_hash(l) for l in b["lines"] if l.strip()]
        if found:
            hashes.setdefault(path, set()).update(found)
            files.setdefault(path, []).append({
                "start_line": b["start"], "end_line": b["start"] + len(b["lines"]) - 1,
                "content_hash": "sha1:" + short_hash("\n".join(b["lines"]))})
    if files:
        record = {
            "version": "0.1.0", "id": str(uuid.uuid5(uuid.NAMESPACE_URL, name)), "timestamp": at, "tool": {"name": tool},
            "files": [{"path": p, "conversations": [{"contributor": {"type": "ai"}, "ranges": r}]}
                      for p, r in files.items()],
            "metadata": {"dev.aigate": {"model": model, "source": source,
                                        "file_line_hashes": {p: sorted(h) for p, h in hashes.items()}}}}
        if revision:
            record["vcs"] = {"type": "git", "revision": revision}
        folder = Path(root) / TRACE_DIR
        folder.mkdir(exist_ok=True)
        (folder / f"{name}.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return len(files)


def tag_commits(repo):
    """Record the code in every agent-signed commit that has no record yet. Returns {agent: commits}."""
    # shortcut: reads the whole history and keeps one file per commit, add a start date for huge projects
    log = _git(repo, "log", "--no-merges",
               "--format=%H%x1f%at%x1f%an <%ae>%x1f%(trailers:key=Co-authored-by,valueonly,separator=%x1f)")
    root = _git(repo, "rev-parse", "--show-toplevel").stdout.strip()
    todo = []
    for line in log.stdout.splitlines() if log.returncode == 0 else []:
        sha, at, *people = line.split("\x1f")
        agent = find_agent(people)
        if agent and not (Path(root) / TRACE_DIR / f"commit-{sha[:12]}.json").exists():
            todo.append((sha, int(at), *agent))

    def tag(commit):
        sha, at, tool, model = commit
        diff = _git(root, "show", "--format=", *DIFF, sha).stdout
        when = datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="seconds")
        return tool if write_trace(root, f"commit-{sha[:12]}", when, diff, tool, model, "commit", sha) else None

    counts = {}
    with ThreadPoolExecutor(8) as pool:
        for tool in filter(None, pool.map(tag, todo)):
            counts[tool] = counts.get(tool, 0) + 1
    return counts


def _snapshot(root, tmp):
    """Git tree id of the project as it is on disk, new files included. The real index is not touched."""
    objects = (Path(root) / _git(root, "rev-parse", "--git-path", "objects").stdout.strip()).resolve()
    index = (Path(root) / _git(root, "rev-parse", "--git-path", "index").stdout.strip())
    if not (tmp / "index").exists() and index.exists():
        shutil.copyfile(index, tmp / "index")
    (tmp / "objects").mkdir(exist_ok=True)
    env = {**os.environ, "GIT_INDEX_FILE": str(tmp / "index"), "GIT_OBJECT_DIRECTORY": str(tmp / "objects"),
           "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(objects)}

    def git(*args):
        r = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=root, env=env, capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
        if r.returncode != 0:
            raise RuntimeError(f"could not take a snapshot of the project: {r.stderr.strip()[-300:]}")
        return r.stdout
    git("add", "-A")
    return git("write-tree").strip(), git


def run_agent(repo, command, name=None):
    """Run a command and tag every line it leaves behind. Returns (exit code, agent name, files tagged)."""
    # shortcut: a person editing the same folder meanwhile is tagged too, give the agent its own git worktree
    root = _git(repo, "rev-parse", "--show-toplevel").stdout.strip()
    if not root:
        raise RuntimeError(f"'{Path(repo).resolve()}' is not a git repository.")
    exe = shutil.which(command[0])
    if not exe:
        raise RuntimeError(f"command not found: {command[0]}")
    name = name or Path(command[0]).stem
    with tempfile.TemporaryDirectory(prefix="aigate-run-", ignore_cleanup_errors=True) as tmp:
        before, _ = _snapshot(root, Path(tmp))
        try:
            code = subprocess.run([exe, *command[1:]], cwd=repo).returncode
        except KeyboardInterrupt:
            code = 130  # stopped by the person: what it wrote so far still counts
        after, git = _snapshot(root, Path(tmp))
        diff = git("diff", *DIFF, before, after)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    files = write_trace(root, f"{now[:19].replace(':', '')}-{uuid.uuid4().hex[:8]}", now, diff, name, None, "run",
                        _git(root, "rev-parse", "-q", "--verify", "HEAD").stdout.strip())
    return code, name, files
