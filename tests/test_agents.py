import json
import subprocess
import sys

import pytest

from aigate import cli
from aigate.agents import find_agent, tag_commits
from aigate.report import load_pieces
from aigate.sections import classify, line_counts


@pytest.fixture
def repo(tmp_path):
    def git(*a):
        return subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True, text=True).stdout
    git("init", "-q"); git("config", "user.email", "t@example.com"); git("config", "user.name", "Dev")
    (tmp_path / "human.py").write_text("def mine():\n    return 'by hand'\n")
    git("add", "."); git("commit", "-qm", "start")
    return tmp_path, git


def pieces(root):
    return {p["title"]: p for p in load_pieces(root)}


@pytest.mark.parametrize("who,expected", [
    ("Claude Opus 4.6 (1M context) <noreply@anthropic.com>", ("claude-code", "Claude Opus 4.6")),
    ("Cursor <cursoragent@cursor.com>", ("cursor", None)),
    ("Copilot <223556219+Copilot@users.noreply.github.com>", ("copilot", None)),
    ("devin-ai-integration[bot] <158243242+devin-ai-integration[bot]@users.noreply.github.com>", ("devin", None)),
    ("Ann (aider) <ann@example.com>", ("aider", None)),
    ("Claude Dupont <claude.dupont@example.com>", None),       # a person
    ("Ann <1234+cursorfan@users.noreply.github.com>", None),
    ("dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>", None),
])
def test_who_is_an_agent(who, expected):
    assert find_agent([who]) == expected


def test_signed_commits_are_tagged_once(repo):
    root, git = repo
    (root / "bot.py").write_text("def bot():\n    return 'from the cloud'\n")
    git("add", "."); git("commit", "-qm", "add bot\n\nCo-authored-by: Cursor <cursoragent@cursor.com>")
    # aider committing a person's own change marks only the committer
    (root / "own.py").write_text("def own():\n    return 'mine too'\n")
    git("add", "."); git("-c", "user.name=Dev (aider)", "commit", "-qm", "x", "--author", "Dev <t@example.com>")
    assert tag_commits(root) == {"cursor": 1} and tag_commits(root) == {}
    found = pieces(root)
    assert list(found) == ["bot()"]
    assert found["bot()"]["written"]["tool"] == "cursor" and found["bot()"]["written"]["source"] == "commit"


def test_exact_tags_beat_a_signature(repo):
    root, git = repo
    (root / "both.py").write_text("def ai():\n    return 'agent'\n\n\ndef person():\n    return 'typed by me'\n")
    (root / ".ai-trace").mkdir()
    from aigate.common import line_hash
    (root / ".ai-trace/x.json").write_text(json.dumps({"files": [{"path": "both.py"}], "metadata": {"dev.aigate": {
        "line_hashes": [line_hash("def ai():"), line_hash("return 'agent'")]}}}, indent=2))
    (root / "other.py").write_text("def other():\n    return 'only signed'\n")
    git("add", "."); git("commit", "-qm", "c\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
    tag_commits(root)
    assert set(pieces(root)) == {"ai()", "other()"}


def test_run_tags_what_any_command_changes(repo):
    root, git = repo
    (root / "draft.py").write_text("def draft():\n    return 'mine, not committed'\n")
    (root / ".gitignore").write_text("secret.txt\n")
    status = git("status", "--short")
    agent = ("import pathlib, subprocess\n"
             "pathlib.Path('new.py').write_text(\"def new():\\n    return 'caf\\u00e9'\\n\", encoding='utf-8')\n"
             "p = pathlib.Path('human.py'); p.write_text(p.read_text() + \"\\n\\ndef added():\\n    return 'by agent'\\n\")\n"
             "pathlib.Path('secret.txt').write_text('x'); pathlib.Path('yarn.lock').write_text('generated')\n"
             "subprocess.run(['git', 'add', 'new.py']); subprocess.run(['git', 'commit', '-qm', 'agent commit'])\n"
             "raise SystemExit(3)\n")
    assert cli.main(["--repo", str(root), "run", "--as", "robo", "--", sys.executable, "-c", agent]) == 3
    left = git("status", "--short")
    assert "draft.py" in status and "?? draft.py" in left and "A " not in left     # nothing was staged for the user
    git("add", ".")
    found = pieces(root)
    assert set(found) == {"new()", "added()"} and found["new()"]["written"]["tool"] == "robo"
    assert found["new()"]["who"] == "ai" and found["new()"]["written"]["source"] == "run"


def test_common_lines_do_not_make_code_ai():
    source = "def a():\n    return None\n\ndef b():\n    x = load()\n    return None\n"
    ai = {line for line in line_counts("def a():\n    return None")}
    assert classify(["def b():", "    x = load()", "    return None"], ai, line_counts(source)) == "unknown"
    assert classify(["def a():", "    return None"], ai, line_counts(source)) == "ai"
    assert classify(["def a():", "    y = 1"], ai, line_counts(source)) == "mixed"
