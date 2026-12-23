import json
import subprocess

import pytest

from aigate import checks, cli, history, review
from aigate.common import line_hash
from aigate.report import build_report

A = "def a():\n    x = 1\n    return x\n"
B = "def b():\n    return 'two'\n"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """Commits go through the real `check` command; external tools and the AI are stubbed."""
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q"); git("config", "user.email", "t@example.com"); git("config", "user.name", "Dev")
    issues = []
    for name in ("secrets", "python_rules", "known_vulns"):
        monkeypatch.setattr(checks, name, lambda *a: [])
    monkeypatch.delenv("AIGATE_REVIEWER", raising=False)
    monkeypatch.setitem(review.BACKENDS, "claude-cli", lambda p: {"sections": [
        {"id": i, "label": "L", "issues": [x for x in issues if f'>{x["line"]}:' in part]}
        for i, part in enumerate(p.split("</section>")[:-1])]})

    def commit(code, gate=True):
        (tmp_path / "m.py").write_text(code)
        folder = tmp_path / ".ai-trace"
        folder.mkdir(exist_ok=True)
        (folder / f"{len(list(folder.glob('*.json')))}.json").write_text(json.dumps({
            "files": [{"path": "m.py"}],
            "metadata": {"dev.aigate": {"line_hashes": [line_hash(l) for l in code.splitlines()]}}}))
        git("add", "m.py")
        if gate:
            monkeypatch.setenv("PRE_COMMIT", "1")
            assert cli.main(["--repo", str(tmp_path), "check"]) == 0
        git("commit", "-qm", "c")

    def states():
        files, _ = history.project_map(tmp_path)
        return {s["name"]: s["state"] for s in files["m.py"]}
    return tmp_path, commit, states, issues


def test_checked_then_changed_around_the_gate(repo):
    root, commit, states, _ = repo
    commit(A + "\n\n" + B)
    assert states() == {"a()": "checked", "b()": "checked"}
    tracked = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True).stdout
    assert ".ai-trace/checked/" in tracked and ".ai-trace/0.json" in tracked   # committed with the code
    commit(A.replace("x = 1", "x = 9") + "\n\n" + B + "\n\ndef c():\n    return 3\n", gate=False)
    assert states() == {"a()": "changed", "b()": "checked", "c()": "never"}
    assert {t: p["state"] for t, p in _pieces(root).items()} == {"a()": "changed", "b()": "checked", "c()": "never"}


def test_partial_change_only_counts_if_the_rest_was_checked(repo):
    _, commit, states, _ = repo
    commit(A, gate=False)
    commit(A.replace("x = 1", "x = 2"))
    assert states() == {"a()": "partly"}


def test_partial_change_keeps_earlier_warnings(repo):
    _, commit, states, issues = repo
    issues.append({"line": 3, "risk": "yellow", "problem": "Hmm.", "fix": "F"})
    commit(A)
    assert states() == {"a()": "warned"}
    issues.clear()
    commit(A.replace("x = 1", "x = 2"))
    assert states() == {"a()": "warned"}


def test_a_class_is_judged_without_its_methods(repo):
    _, commit, states, issues = repo
    code = "class C:\n    size = 1\n\n    def get(self):\n        return 1\n"
    issues.append({"line": 5, "risk": "yellow", "problem": "Hmm.", "fix": "F"})
    commit(code)
    assert states() == {"class C": "checked", "C.get()": "warned"}
    commit(code.replace("return 1", "return 2"), gate=False)
    assert states() == {"class C": "checked", "C.get()": "changed"}


def test_nothing_is_recorded_when_the_review_did_not_run(repo, monkeypatch):
    _, commit, states, _ = repo
    monkeypatch.setenv("AIGATE_REVIEWER", "off")
    commit(A)
    assert states() == {"a()": "never"}


def test_manual_check_records_nothing(repo, monkeypatch):
    root, commit, _, _ = repo
    commit(A, gate=False)
    monkeypatch.delenv("PRE_COMMIT", raising=False)
    (root / "m.py").write_text(A + "\n\n" + B)
    subprocess.run(["git", "add", "m.py"], cwd=root, check=True)
    assert cli.main(["--repo", str(root), "check"]) == 0
    assert not (root / history.CHECKED_DIR).exists()


def test_report_hides_secrets_and_escapes(repo, monkeypatch):
    root, commit, _, _ = repo
    commit("def a():\n    k = 'sk-not-real'\n    return '<script>'\n", gate=False)
    monkeypatch.setattr(checks, "secrets", lambda root: [
        {"layer": "secrets", "path": "m.py", "line": 2, "end_line": 2, "rule": "k", "message": "m"}])
    html = build_report(root)
    assert "sk-not-real" not in html and "return '<script>'" not in html and "return '\\u003cscript>'" in html


def _pieces(root):
    html = build_report(root)
    return {p["title"]: p for p in json.loads(html.split('id="data">')[1].split("</script>")[0])["pieces"]}


def test_page_links_each_piece_to_its_commit_and_review(repo):
    root, commit, _, issues = repo
    commit(A, gate=False)
    issues.append({"line": 7, "risk": "yellow", "problem": "Hmm.", "fix": "F"})
    commit(A + "\n\n" + B)
    subprocess.run(["git", "commit", "-q", "--amend", "-m", "add b"], cwd=root, check=True)
    p = _pieces(root)
    assert (p["a()"]["commit"]["summary"], p["b()"]["commit"]["summary"]) == ("c", "add b")
    assert p["b()"]["who"] == "ai"
    assert p["b()"]["hits"] == [7] and p["b()"]["problems"][0]["message"] == "Hmm."
    # the review stays on the right line when the function moves
    (root / "m.py").write_text("import os\n" + A + "\n\n" + B)
    subprocess.run(["git", "add", "m.py"], cwd=root, check=True)
    p = _pieces(root)
    assert p["b()"]["hits"] == [8] and p["b()"]["state"] == "warned"
    assert p["b()"]["passport"].startswith("AI-") and "Code outside functions" not in p   # "import os" is human


def test_check_all_covers_code_committed_around_the_gate(repo, monkeypatch):
    root, commit, states, issues = repo
    monkeypatch.delenv("PRE_COMMIT", raising=False)
    issues.append({"line": 7, "risk": "red", "problem": "Bad.", "fix": "F"})
    commit(A + "\n\n" + B, gate=False)                    # b() returns on line 7
    (root / "human.py").write_text("print('mine')\n")
    subprocess.run(["git", "add", "human.py"], cwd=root, check=True)
    assert states() == {"a()": "never", "b()": "never"}
    assert cli.main(["--repo", str(root), "check", "--all"]) == 0
    assert states() == {"a()": "checked", "b()": "blocked"}
    staged = subprocess.run(["git", "diff", "--cached", "--name-only"], cwd=root, capture_output=True, text=True).stdout
    assert staged.split() == ["human.py"]                  # it saves results but stages nothing
    # still shown after an ordinary check of something else
    assert cli.main(["--repo", str(root), "check"]) == 0
    assert states()["b()"] == "blocked"
    # an edit elsewhere in the function that passes the gate must not turn it green
    issues.clear()
    commit(A + "\n\n" + B.replace("def b():", "def b():\n    y = 2"))
    assert states()["b()"] == "changed"
    # a full check of the new version does
    assert cli.main(["--repo", str(root), "check", "--all"]) == 0
    assert states() == {"a()": "checked", "b()": "checked"}


def test_check_all_saves_nothing_if_the_review_did_not_run(repo, monkeypatch):
    root, commit, states, _ = repo
    commit(A, gate=False)
    monkeypatch.setenv("AIGATE_REVIEWER", "off")
    assert cli.main(["--repo", str(root), "check", "--all"]) == 1
    assert states() == {"a()": "never"}
