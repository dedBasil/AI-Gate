"""Which AI-written functions the automatic checks looked at, and with what result.

Every commit through the gate, and every `check --all`, adds one file to .ai-trace/checked/. A record belongs to the exact text of a function: change
the function and it no longer matches. Code committed around the gate has no record at all.
"""
import json
import tempfile
from collections import Counter
from pathlib import Path

from aigate import checks
from aigate.common import TRACE_DIR
from aigate.gate import _git, export_staged, redacted_files, state_file
from aigate.passport import (add_origins, assign, human_state, load_json_dir, load_reviews, now,
                             write_record)
from aigate.sections import file_sections, load_ai_hashes

CHECKED_DIR = f"{TRACE_DIR}/checked"


def load_checked(repo):
    """{(path, name): {code_hash: record}}, newest record last."""
    out = {}
    for c in sorted(load_json_dir(Path(repo) / CHECKED_DIR), key=lambda c: c["at"]):
        for s in c["sections"]:
            out.setdefault((s["path"], s["name"]), {})[s["code_hash"]] = {**s, "by": c["by"], "at": c["at"]}
    return out


def _known(repo, checked):
    """Every earlier record that carries a passport id, oldest first."""
    return sorted([r for by_hash in checked.values() for r in by_hash.values()] + load_reviews(repo),
                  key=lambda r: r["at"])


def _inside(f, s):
    return f["path"] == s["path"] and f["line"] in s["unit_lines"]


def _problem(f, s):
    # "at" counts the function's non-blank lines, so it still fits when the function moves in the file
    return {"message": f.get("explain") or f["message"], "fix": f.get("fix"), "signoff": f.get("signoff"),
            "id": f["id"] if f["severity"] == "red" else None, "at": s["unit_lines"].index(f["line"])}


def _last_commits(repo, path, exported):
    """{line number: commit that last changed it} for the staged text of a file; {} if never committed."""
    r = _git(repo, "blame", "--porcelain", "--contents", str(exported), "--", path)
    commits, lines, now = {}, {}, None
    for line in r.stdout.split("\n") if r.returncode == 0 else []:
        if line.startswith("\t"):
            continue
        key, _, value = line.partition(" ")
        if len(key) >= 40:
            now = commits.setdefault(key, {"id": key[:7]})
            if key.strip("0"):  # all zeros: staged but not committed yet
                lines[int(value.split()[1])] = now
        elif key in ("author", "committer-time", "summary"):
            now[key] = int(value) if key == "committer-time" else value
    return lines


def _previous(repo, s, checked):
    """Records of this function as it was before the commit; None if any part was never checked."""
    old = _git(repo, "show", f"HEAD:{s['path']}")
    known = checked.get((s["path"], s["name"]), {})
    before = [t for t in file_sections(s["path"], old.stdout, set()) if t["name"] == s["name"]]
    if old.returncode != 0 or not before or any(t["code_hash"] not in known for t in before):
        return None
    return [known[t["code_hash"]] for t in before]


def record_checks(repo, sections, findings):
    """Save the result for each AI-written function. Returns {result: count}, or None if a check did not run."""
    if any(f["rule"] == "skipped" and f["layer"] in ("secrets", "code", "ai-review") for f in findings):
        return None  # a check did not run, so nothing here may be called checked
    checked, done = load_checked(repo), {}
    for s in sections:
        if s["contributor"] == "unknown" or (s["path"], s["unit_start"]) in done:
            continue
        mine = [f for f in findings if _inside(f, s)]
        problems = [_problem(f, s) for f in mine]
        found = {f["severity"] for f in mine}
        result = ("blocked" if "red" in found else "signed" if "reviewed" in found else "warned" if mine else "checked")
        if not s["whole"]:  # only some lines were checked now, so the rest relies on earlier checks
            before = _previous(repo, s, checked)
            if result == "blocked":
                pass
            elif before is None:
                result = "partly"
            elif any(b["result"] in ("signed", "partly", "blocked") for b in before):
                continue  # accepted for the old text only: shows as changed until looked at again
            else:
                problems += [{**p, "at": None} for b in before for p in b["problems"]]
                result = "warned" if problems and result == "checked" else result
        done[s["path"], s["unit_start"]] = {
            "path": s["path"], "name": s["name"], "code_hash": s["code_hash"],
            "label": s.get("label"), "result": result, "problems": problems}
    if not done:
        return {}
    hashes = load_ai_hashes(repo)
    files = {p: file_sections(p, _git(repo, "show", f":{p}").stdout, hashes.get(p, set())) for p in {k[0] for k in done}}
    ids = assign(repo, files, _known(repo, checked))
    for key, record in done.items():
        record["passport"] = ids.get(key)
    write_record(Path(repo) / CHECKED_DIR, {
        "at": now(), "by": _git(repo, "config", "user.name").stdout.strip() or "unknown",
        "sections": list(done.values())})
    return Counter(d["result"] for d in done.values())


def stage_records(repo):
    """Commit the tags, checks and reviews with the code: a teammate's clone needs them."""
    _git(repo, "add", "--", TRACE_DIR)


def project_map(repo):
    """({path: [sections with "state"]} for files with AI-written code, number of other files)."""
    r = _git(repo, "ls-files", "-z")
    if r.returncode != 0:
        raise RuntimeError(f"'{Path(repo).resolve()}' is not a git repository.")
    tracked = [p for p in r.stdout.split("\0") if p and not p.startswith(TRACE_DIR + "/")]
    hashes, checked, files = load_ai_hashes(repo), load_checked(repo), {}
    try:
        last = json.loads(state_file(repo, "aigate-last.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        last = {"sections": [], "findings": []}
    paths = [p for p in tracked if p in hashes]
    if paths:
        with tempfile.TemporaryDirectory(prefix="aigate-") as tmp:
            root = Path(tmp)
            export_staged(repo, paths, root)
            for p in paths:
                try:
                    if not (root / p).is_symlink():
                        files[p] = file_sections(p, (root / p).read_text(encoding="utf-8"), hashes[p])
                except (OSError, UnicodeDecodeError):
                    continue  # submodule or binary
            files = {p: ss for p, ss in files.items() if any(s["contributor"] != "unknown" for s in ss)}
            every = [s for ss in files.values() for s in ss]
            add_origins(repo, files)
            ids, reviews = assign(repo, files, _known(repo, checked)), load_reviews(repo)
            for s in every:
                s["passport"] = ids.get((s["path"], s["unit_start"]))
                s["reviews"] = [r for r in reviews if r["passport"] == s["passport"]]
                s["human"] = human_state(s, s["reviews"])
            found = checks.secrets(root)
            can_show = not any(f["rule"] == "skipped" for f in found)
            text = redacted_files(root, every, found + checks.python_rules(root, list(files)))
            for s in every:  # the page may be shared, so it never contains a detected secret
                s["lines"] = text[s["path"]][s["start_line"] - 1:s["end_line"]] if can_show else []
            for p, ss in files.items():
                commits = _last_commits(repo, p, root / p)
                for s in ss:
                    s["commit"] = max((commits[n] for n in s["unit_lines"] if n in commits),
                                      key=lambda c: c["committer-time"], default=None)
    for s in (s for ss in files.values() for s in ss):
        _set_state(s, checked.get((s["path"], s["name"]), {}), last)
    return files, len(tracked) - len(files)


def _set_state(s, known, last):
    if s["contributor"] == "unknown":
        s["state"] = "untagged"
        return
    rec = known.get(s["code_hash"])
    if rec:
        s.update(state=rec["result"], label=rec["label"], problems=rec["problems"], by=rec["by"], at=rec["at"])
        return
    s["state"] = "changed" if known and s["name"] else "never"
    seen = next((t for t in last["sections"] if t["path"] == s["path"] and t["code_hash"] == s["code_hash"]), None)
    if seen:
        s["label"] = seen.get("label")
        red = [f for f in last["findings"] if f["severity"] == "red" and _inside(f, s)]
        if red:
            s["state"] = "blocked"
            s["problems"] = [_problem(f, s) for f in red]
