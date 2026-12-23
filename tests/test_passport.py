import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request

import pytest

from aigate import trace_hook
from aigate.common import line_hash
from aigate.passport import save_review
from aigate.report import build_report, load_pieces
from aigate.serve import make_server

A = "def a():\n    x = 1\n    return x\n"
B = "def b():\n    return 'two'\n"


@pytest.fixture
def repo(tmp_path):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q"); git("config", "user.email", "t@example.com"); git("config", "user.name", "Dev")

    def write(name, code):
        (tmp_path / name).write_text(code)
        folder = tmp_path / ".ai-trace"
        folder.mkdir(exist_ok=True)
        n = len(list(folder.glob("*.json")))
        (folder / f"{n}.json").write_text(json.dumps({
            "timestamp": f"2026-12-0{n + 1}T00:00:00+00:00", "tool": {"name": "claude-code"}, "files": [{"path": name}],
            "metadata": {"dev.aigate": {"model": f"m{n}", "line_hashes": [line_hash(l) for l in code.splitlines()]}}}))
        git("add", ".")

    def pieces():
        return {(p["path"], p["title"]): p for p in load_pieces(tmp_path)}
    return tmp_path, write, pieces


def test_passport_survives_edits_and_moves(repo):
    root, write, pieces = repo
    write("m.py", "import os\n\n\n" + A + "\n\n" + B)
    before = pieces()
    ids = {t: p["passport"] for (_, t), p in before.items()}
    assert len(set(ids.values())) == 3 and pieces() == before
    for p in before.values():
        save_review(root, p, "read", "")
    # edited, with other code added above it
    write("m.py", "import os\nimport sys\n\n\ndef new():\n    return 0\n\n\n" + A.replace("x = 1", "x = 5") + "\n\n" + B)
    now = pieces()
    assert {t: now["m.py", t]["passport"] for t in ids} == ids
    assert {t: p["human"] for (_, t), p in now.items()} == {
        "Code outside functions": "changed", "new()": "needs", "a()": "changed", "b()": "read"}
    assert now["m.py", "a()"]["written"]["model"] == "m1"      # this version came from the second write
    assert now["m.py", "b()"]["written"]["model"] == "m0"      # unchanged since the first
    # a copy is a new piece; a move keeps the passport and its review
    write("other.py", B)
    assert pieces()["other.py", "b()"]["passport"] != ids["b()"]
    write("m.py", "import os\n\n\n" + A)
    moved = pieces()["other.py", "b()"]
    assert (moved["passport"], moved["human"]) == (ids["b()"], "read")


def test_newest_review_of_this_version_counts(repo):
    root, write, pieces = repo
    write("m.py", A)
    p = pieces()["m.py", "a()"]
    save_review(root, p, "read", "")
    save_review(root, p, "issue", "x is <script>")
    now = pieces()["m.py", "a()"]
    assert now["human"] == "issue" and [r["verdict"] for r in now["reviews"]] == ["read", "issue"]
    assert "x is <script>" not in build_report(root)


def test_only_the_open_page_can_save_reviews(repo):
    root, write, pieces = repo
    write("m.py", A)
    server, url = make_server(root)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base, token = url.split("/?t=")
    p = pieces()["m.py", "a()"]

    def call(url, body=None, **headers):
        req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None,
                                     headers={k.replace("_", "-"): v for k, v in headers.items()})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
    try:
        good = {"passport": p["passport"], "code_hash": p["code_hash"], "verdict": "read"}
        assert call(base + "/")[0] == call(base + "/?t=wrong")[0] == 403
        assert call(url, Host="evil.example")[0] == 403
        assert call(base + "/review", good, X_Token=token)[0] == 400           # nothing was shown yet
        assert p["passport"] in call(url)[1]
        assert call(base + "/review", good)[0] == 403
        assert call(base + "/review", good, X_Token=token, Host="evil.example")[0] == 403
        for bad in ({"verdict": "checked"}, {"verdict": "issue", "note": " "}, {"code_hash": "0"}):
            assert call(base + "/review", {**good, **bad}, X_Token=token)[0] == 400
        assert not (root / ".ai-trace/reviews").exists()
        status, out = call(base + "/review", good, X_Token=token)
        assert status == 200 and json.loads(out)["human"] == "read"
        assert pieces()["m.py", "a()"]["reviews"][0]["by"] == "Dev"
    finally:
        server.shutdown(); server.server_close()


def test_agent_cannot_open_the_review_page(repo):
    r = subprocess.run([sys.executable, "-m", "aigate.cli", "--repo", str(repo[0]), "open"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    assert r.returncode == 2 and "needs a person" in r.stdout


def test_hook_finds_the_model(tmp_path):
    log = tmp_path / "log.jsonl"
    log.write_text('{"message":{"model":"claude-a"}}\n{"message":{"model":"claude-b","text":"{\\"model\\":\\"fake\\"}"}}\n'
                   '{"message":{"model":"<synthetic>"}}\n')
    assert trace_hook.model_name({"transcript_path": str(log)}) == "claude-b"
    assert trace_hook.model_name({}) is None
