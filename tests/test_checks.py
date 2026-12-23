import io
import json
import random
import string
import subprocess
import sys

import pytest

from aigate import checks, trace_hook
from aigate.cli import main
from aigate.common import find_tool
from aigate.gate import severity


def test_requirement_names():
    text = "# deps\nFlask==2.0  # web\nrequests>=2\n-r other.txt\n\nPy_YAML[extra]~=6\n"
    assert checks.requirement_names(text) == {"flask", "requests", "py-yaml"}


def test_npm_names():
    text = json.dumps({"name": "x", "scripts": {"test": "jest"},
                       "dependencies": {"lodash": "^4"}, "devDependencies": {"@types/node": "1"}})
    assert checks.npm_names(text) == {"lodash", "@types/node"}
    assert checks.npm_names("not json") == set()


@pytest.mark.parametrize("finding,who,expected", [
    ({"layer": "secrets", "rule": "x"}, "unknown", "red"),      # secrets block whoever wrote them
    ({"layer": "code", "rule": "S307"}, "ai", "red"),
    ({"layer": "code", "rule": "S307"}, "mixed", "red"),
    ({"layer": "code", "rule": "S307"}, "unknown", "yellow"),    # untagged code only warns
    ({"layer": "code", "rule": "S307"}, None, None),             # line not added by this commit
    ({"layer": "packages", "rule": "package-not-found"}, None, "red"),
    ({"layer": "packages", "rule": "known-vulnerability"}, None, "yellow"),
    ({"layer": "code", "rule": "skipped"}, None, "yellow"),
    ({"layer": "code", "rule": "S324"}, "ai", "yellow"),
    ({"layer": "code", "rule": "S324", "ai_risk": "red"}, "ai", "red"),
    ({"layer": "code", "rule": "S603"}, "ai", "yellow"),         # fires on every subprocess call
])
def test_severity(finding, who, expected):
    f = {"path": "a.py", "line": 3, **finding}
    added = {"a.py": {3: who}} if who else {}
    assert severity(f, added) == expected


def test_new_packages_only_checks_added_ones(monkeypatch):
    seen = []
    monkeypatch.setattr(checks, "package_status",
                        lambda eco, n: seen.append((eco, n)) or ("package-not-found", "nope"))
    out = checks.new_packages({"requirements.txt": ("flask==1\n", "flask==2\nmade-up-pkg==1\n")})
    assert seen == [("pypi", "made-up-pkg")]
    assert out[0]["rule"] == "package-not-found"


needs_tools = pytest.mark.skipif(not (find_tool("gitleaks") and find_tool("ruff")),
                                 reason="gitleaks and ruff must be installed")


@needs_tools
def test_gate_end_to_end(tmp_path, monkeypatch, capsys):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q"); git("config", "user.email", "t@example.com"); git("config", "user.name", "t")
    (tmp_path / "README.md").write_text("x\n")
    git("add", "."); git("commit", "-qm", "init")
    monkeypatch.setattr(checks, "package_status", lambda eco, n: None)  # no network in tests
    monkeypatch.setenv("AIGATE_REVIEWER", "off")

    # AI writes code with shell injection; the hook tags it.
    ai_code = "import subprocess\n\ndef ping(host):\n    return subprocess.run('ping ' + host, shell=True)\n"
    (tmp_path / "net.py").write_text(ai_code)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(
        {"tool_name": "Write", "tool_input": {"file_path": str(tmp_path / "net.py"), "content": ai_code}}).encode())))
    with pytest.raises(SystemExit):
        trace_hook.main()
    # A human writes the same kind of bug: warn, don't block.
    (tmp_path / "human.py").write_text("def calc(x):\n    return eval(x)\n")
    git("add", "human.py", "net.py")

    assert main(["--repo", str(tmp_path), "check", "--json", "--strict"]) == 1
    out = json.loads(capsys.readouterr().out)
    sev = {(f["path"], f["rule"]): f["severity"] for f in out["findings"]}
    assert sev[("net.py", "S602")] == "red"
    assert sev[("human.py", "S307")] == "yellow"

    # Fix the AI code: no red left, so the gate passes.
    (tmp_path / "net.py").write_text("import subprocess\n\ndef ping(host):\n"
                                     "    return subprocess.run(['ping', host])\n")
    git("rm", "-q", "--cached", "human.py"); git("add", "net.py")
    assert main(["--repo", str(tmp_path), "check", "--json"]) == 0
    capsys.readouterr()

    # A secret blocks even in untagged code.
    token = "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))
    (tmp_path / "cfg.py").write_text(f'TOKEN = "{token}"\n')
    git("add", "cfg.py")
    assert main(["--repo", str(tmp_path), "check", "--json", "--strict"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert any(f["layer"] == "secrets" and f["path"] == "cfg.py" for f in out["findings"])


def test_a_crashed_tool_is_not_a_clean_result(tmp_path, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(checks, "find_tool", lambda name: name)
    monkeypatch.setattr(checks, "_run", lambda cmd: SimpleNamespace(returncode=2, stdout="", stderr="boom"))
    for found in (checks.secrets(tmp_path), checks.python_rules(tmp_path, ["a.py"])):
        assert found[0]["rule"] == "skipped" and "boom" in found[0]["message"]


def test_hook_tags_files_with_non_english_text(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    code = "<a>\u2190 Back \u00b7 caf\u00e9 \U0001f680</a>\n"
    f = tmp_path / "page.html"
    f.write_text(code + "<p>formatted since</p>\n", encoding="utf-8")
    for content in (code, code + "<p>not in the file any more</p>\n"):
        event = {"tool_name": "Write", "tool_input": {"file_path": str(f), "content": content}}
        subprocess.run([sys.executable, "-m", "aigate.trace_hook"], check=True,
                       input=json.dumps(event, ensure_ascii=False).encode("utf-8"))
        record = max((tmp_path / ".ai-trace").glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
        assert trace_hook.line_hash(code.strip()) in json.loads(record.read_text())["metadata"]["dev.aigate"]["line_hashes"]
        record.unlink()
