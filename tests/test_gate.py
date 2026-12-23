import io
import json
import subprocess
import sys

import pytest

from aigate import trace_hook
from aigate.sections import classify, find_sections, parse_diff, line_counts
from aigate.common import line_hash

DIFF = """\
diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -3,0 +4,2 @@ def x():
+    a = 1
+    b = 2
@@ -10 +11,0 @@
-gone = True
diff --git a/old.py b/old.py
--- a/old.py
+++ /dev/null
@@ -1 +0,0 @@
-x = 1
"""


def test_parse_diff_keeps_only_added_blocks():
    assert parse_diff(DIFF) == [{"path": "app.py", "start": 4, "lines": ["    a = 1", "    b = 2"]}]


def test_classify():
    ai = {line_hash("a = 1"), line_hash("b = 2")}
    assert classify(["a = 1", "  b = 2  ", "}"], ai, line_counts("a = 1\nb = 2\nc = 3")) == "ai"  # whitespace + braces ignored
    assert classify(["a = 1", "c = 3"], ai, line_counts("a = 1\nb = 2\nc = 3")) == "mixed"
    assert classify(["c = 3"], ai, line_counts("a = 1\nb = 2\nc = 3")) == "unknown"
    assert classify(["}", ""], ai, line_counts("a = 1\nb = 2\nc = 3")) is None


@pytest.fixture
def repo(tmp_path):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "app.py").write_text("def add(a, b):\n    return a + b\n")
    git("add", ".")
    git("commit", "-qm", "init")
    return tmp_path, git


def run_hook(monkeypatch, event):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(event).encode())))
    with pytest.raises(SystemExit) as e:
        trace_hook.main()
    assert e.value.code == 0


def test_end_to_end(repo, monkeypatch):
    repo, git = repo
    # Agent edits app.py (partial-line edit) and writes a new file.
    app = repo / "app.py"
    app.write_text("def add(a, b):\n    return a + b\n\ndef sub(a, b):\n    return a - b\n")
    run_hook(monkeypatch, {"tool_name": "Edit", "session_id": "s1", "tool_input": {
        "file_path": str(app), "old_string": "a + b\n",
        "new_string": "a + b\n\ndef sub(a, b):\n    return a - b\n"}})
    (repo / "db.py").write_text("import sqlite3\nconn = sqlite3.connect('x.db')\n")
    run_hook(monkeypatch, {"tool_name": "Write", "tool_input": {
        "file_path": str(repo / "db.py"), "content": "import sqlite3\nconn = sqlite3.connect('x.db')\n"}})
    # Human writes a file with no hook event.
    (repo / "notes.py").write_text("TODO_LIST = ['ship it']\n")

    records = list((repo / ".ai-trace").glob("*.json"))
    assert len(records) == 2
    rec = json.loads(records[0].read_text())
    assert rec["version"] == "0.1.0" and rec["vcs"]["type"] == "git"

    git("add", ".")
    got = {(s["path"], s["contributor"]) for s in find_sections(repo)}
    assert got == {("app.py", "ai"), ("db.py", "ai"), ("notes.py", "unknown")}


def test_sections_outside_git_gives_clear_error(tmp_path, capsys):
    from aigate.cli import main
    assert main(["--repo", str(tmp_path), "sections"]) == 2
    assert "Is it a git repository?" in capsys.readouterr().out


def test_hook_ignores_files_outside_git(tmp_path, monkeypatch):
    f = tmp_path / "loose.py"
    f.write_text("x = 1\n")
    run_hook(monkeypatch, {"tool_name": "Write", "tool_input": {"file_path": str(f), "content": "x = 1\n"}})
    assert not (tmp_path / ".ai-trace").exists()
