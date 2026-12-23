import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from aigate import checks, cli, gate, review
from aigate.common import line_hash

CODE = 'def find(db, key):\n    API = "sk-not-real"\n    return db.get(key)\n'


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repo with one staged AI-written file. External tools are stubbed; the AI gives `answer`."""
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q"); git("config", "user.email", "t@example.com"); git("config", "user.name", "Rev Iewer")
    (tmp_path / "a.py").write_text(CODE)
    trace(tmp_path, "a.py", CODE)
    git("add", ".")
    prompts, answer = [], {"issues": [issue(3, "red")]}
    for name in ("python_rules", "known_vulns"):
        monkeypatch.setattr(checks, name, lambda *a: [])
    monkeypatch.setattr(checks, "secrets", lambda root: [
        {"layer": "secrets", "path": "a.py", "line": 2, "end_line": 2, "rule": "key", "message": "A key"}])
    monkeypatch.delenv("AIGATE_REVIEWER", raising=False)
    monkeypatch.delenv("AIGATE_MODEL", raising=False)
    monkeypatch.setitem(review.BACKENDS, "claude-cli", lambda p: prompts.append(p) or {
        "sections": [{"id": 0, "label": "Looks up a [key]", "issues": answer["issues"]}]})
    return tmp_path, git, prompts, answer


def trace(root, path, code):
    (root / ".ai-trace").mkdir(exist_ok=True)
    (root / ".ai-trace" / f"{path.strip('.')}.json").write_text(json.dumps({
        "files": [{"path": path}],
        "metadata": {"dev.aigate": {"line_hashes": [line_hash(l) for l in code.splitlines()]}}}))


def issue(line, risk):
    return {"line": line, "risk": risk, "problem": "Bad <b>thing</b>.", "fix": "Do [this]."}


def by_layer(repo):
    return {f["layer"]: f for f in gate.run_gate(repo)[1]}


def test_secret_is_never_sent_or_stored(repo):
    root, _, prompts, _ = repo
    assert by_layer(root)["ai-review"]["severity"] == "red"
    assert "[REDACTED]" in prompts[0] and "sk-not-real" not in prompts[0]
    stored = "".join(p.read_text() for p in (root / ".git").glob("aigate-*"))
    assert "Looks up" in stored and "sk-not-real" not in stored


def test_no_review_when_secrets_were_not_scanned(repo, monkeypatch):
    root, _, prompts, _ = repo
    monkeypatch.setattr(checks, "secrets", lambda root: checks._skipped("secrets", "gitleaks"))
    assert by_layer(root)["ai-review"]["rule"] == "skipped" and prompts == []


def test_answer_is_cached_until_code_changes(repo):
    root, git, prompts, _ = repo
    gate.run_gate(root); gate.run_gate(root)
    assert len(prompts) == 1
    (root / "a.py").write_text(CODE + "    # more\n"); git("add", ".")
    gate.run_gate(root)
    assert len(prompts) == 2


def test_wrong_line_number_does_not_hide_a_finding(repo):
    root, _, _, answer = repo
    answer["issues"] = [issue(999, "red")]
    assert by_layer(root)["ai-review"]["line"] == 1


def test_failed_review_warns_and_keeps_other_blocks(repo, monkeypatch):
    root, *_ = repo
    monkeypatch.setitem(review.BACKENDS, "claude-cli", lambda p: {"nonsense": 1})
    got = by_layer(root)
    assert got["ai-review"]["rule"] == "skipped" and got["ai-review"]["severity"] == "yellow"
    assert got["secrets"]["severity"] == "red"


def test_ai_joins_rule_finding_and_can_raise_but_not_lower_it():
    def merged(rule, risk):
        fs = [{"layer": "code", "path": "a.py", "line": 3, "rule": rule, "message": "m"}]
        gate.merge_ai(fs, [{"layer": "ai-review", "path": "a.py", "line": 3, "rule": risk,
                            "message": "why", "fix": "f"}])
        assert len(fs) == 1 and fs[0]["explain"] == "why"
        return gate.severity(fs[0], {"a.py": {3: "ai"}})
    assert merged("S603", "red") == "red"      # low-confidence rule, raised by the AI
    assert merged("S603", "yellow") == "yellow"
    assert merged("S307", "yellow") == "red"   # the AI cannot talk a rule finding down


def test_signoff(repo, monkeypatch, capsys):
    root, git, _, _ = repo
    monkeypatch.setattr(checks, "secrets", lambda root: [])
    fid = by_layer(root)["ai-review"]["id"]
    cmd = ["--repo", str(root), "reviewed", fid, "--reason", "internal <only>"]
    r = subprocess.run([sys.executable, "-m", "aigate.cli", *cmd], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True)
    assert r.returncode == 2 and "needs a person" in r.stdout  # an agent has no terminal
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _: "no")
    assert cli.main(cmd) == 1
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    assert cli.main(cmd) == 0
    capsys.readouterr()
    assert cli.main(["--repo", str(root), "check", "--strict"]) == 0
    out = capsys.readouterr().out
    assert "Accepted by Rev Iewer" in out and "Looks up a [key]" in out

    (root / "a.py").write_text(CODE + "\n\ndef other():\n    return 1\n"); git("add", ".")
    assert cli.main(["--repo", str(root), "check", "--strict"]) == 0   # another function changed: still valid
    (root / "a.py").write_text(CODE.replace("db.get(key)", "db.get(key) or eval(key)")); git("add", ".")
    assert cli.main(["--repo", str(root), "check", "--strict"]) == 1   # changed code needs a new sign-off
    assert cli.main(["--repo", str(root), "check"]) == 0             # by default nothing is blocked


def test_signoff_file_written_by_ai_blocks(repo):
    root, git, _, _ = repo
    forged = '[\n{"id": "x"}\n]\n'
    (root / gate.SIGNOFFS).write_text(forged)
    trace(root, gate.SIGNOFFS, forged)
    git("add", ".")
    assert by_layer(root)["sign-off"]["severity"] == "red"


def test_openai_backend(monkeypatch):
    seen = {}

    class Fake(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["path"] = self.path
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = json.dumps({"choices": [{"message": {"content": '{"sections": []}'}}]}).encode()
            self.send_response(200); self.end_headers(); self.wfile.write(out)

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("OPENAI_BASE_URL", f"http://127.0.0.1:{srv.server_port}/v1")
    monkeypatch.delenv("AIGATE_MODEL", raising=False)
    with pytest.raises(RuntimeError):
        review._openai("code")                 # never guess a paid model
    monkeypatch.setenv("AIGATE_MODEL", "some-model")
    assert review._openai("code") == {"sections": []}
    srv.shutdown()
    assert seen["path"] == "/v1/chat/completions" and seen["body"]["model"] == "some-model"


def test_missing_answers_are_asked_for_again(tmp_path, monkeypatch):
    from aigate.review import BACKENDS, TRIES, review
    from aigate.sections import file_sections
    src = "def a():\n    return 1\n\n\ndef b():\n    return 2\n"
    prompts, stuck = [], []

    def lazy(prompt):  # answers only the first section it is given
        prompts.append(prompt)
        first = int(prompt.split('id="')[1].split('"')[0])
        return {"sections": [{"id": 0 if stuck else first, "label": f"L{first}", "issues": []}]}
    monkeypatch.delenv("AIGATE_REVIEWER", raising=False)
    monkeypatch.setitem(BACKENDS, "claude-cli", lazy)

    def run(cache):
        sections = file_sections("m.py", src, set())
        for s in sections:
            s["contributor"] = "ai"
        return review(sections, {"m.py": src.split("\n")}, tmp_path / cache), sections
    found, sections = run("1.json")
    assert found == [] and [s["label"] for s in sections] == ["L0", "L1"] and len(prompts) == 2
    prompts.clear(); stuck.append(True)
    (f,), _ = run("2.json")
    assert f["rule"] == "skipped" and "m.py:5" in f["message"] and "m.py:1" not in f["message"]
    assert len(prompts) == TRIES


def test_many_sections_are_sent_in_batches(tmp_path, monkeypatch):
    from aigate.review import BATCH_SECTIONS, review
    from aigate.sections import file_sections
    src = "\n\n".join(f"def f{i}():\n    return {i}" for i in range(BATCH_SECTIONS * 2 + 1))
    sizes = []

    def answer(prompt):
        ids = [int(p.split('"')[0]) for p in prompt.split('<section id="')[1:]]
        sizes.append(len(ids))
        if len(ids) == 1:
            raise RuntimeError("offline")
        return {"sections": [{"id": i, "label": f"L{i}", "issues": []} for i in ids]}
    monkeypatch.delenv("AIGATE_REVIEWER", raising=False)
    monkeypatch.setitem(review.__globals__["BACKENDS"], "claude-cli", answer)
    sections = file_sections("m.py", src, set())
    for s in sections:
        s["contributor"] = "ai"
    f, = review(sections, {"m.py": src.split("\n")}, tmp_path / "c.json")
    assert sorted(sizes) == [1, BATCH_SECTIONS, BATCH_SECTIONS]
    assert "offline" in f["message"] and [s.get("label") for s in sections][:-1] == [f"L{i}" for i in range(len(sections) - 1)]
