"""The commit gate: check the staged changes and decide pass or block.

Severity rules:
  red      (blocks the commit) - a secret on an added line; a security rule hit on an
                                 AI-written or mixed line; a package that does not exist;
                                 a problem the AI review calls exploitable
  yellow   (warning)           - a rule hit on untagged lines; a brand-new or vulnerable
                                 package; a check that could not run
  reviewed (passes)            - a red finding that a person signed off with `aigate reviewed`
Findings on lines this commit did not add are dropped: the gate judges the change,
not the file's history. `check --all` compares with an empty project instead, so every line
of every file with AI-written code is judged.
"""
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from aigate import checks
from aigate.common import TRACE_DIR, short_hash
from aigate.review import review
from aigate.sections import empty_tree, find_sections

DEP_FILES = ("package.json",)
SIGNOFFS = ".aigate-reviews.json"  # committed with the code: who accepted which risk, and why
PASSWORD_RULES = {"S105", "S106", "S107"}
STRING = re.compile(r"""(["'])(?:\\.|(?!\1).)*\1""")


def _git(repo, *args, input=None):
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=repo, input=input,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")


def state_file(repo, name):
    """A file inside .git: per-clone working state that is never committed."""
    return Path(repo) / _git(repo, "rev-parse", "--git-path", name).stdout.strip()


def staged_paths(repo, base=None):
    r = _git(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z", *([base] if base else []))
    if r.returncode != 0:
        raise RuntimeError(f"cannot read staged changes in '{Path(repo).resolve()}'. Is it a git repository?")
    return [p for p in r.stdout.split("\0") if p and p != SIGNOFFS and not p.startswith(TRACE_DIR + "/")]


def export_staged(repo, paths, dest):
    """Write the staged (not working-tree) version of each file under dest."""
    r = _git(repo, "checkout-index", "-z", "--stdin", f"--prefix={dest.as_posix()}/",
             input="\0".join(paths))
    if r.returncode != 0:
        raise RuntimeError(f"could not export staged files: {r.stderr.strip()}")


def is_dep_file(path):
    name = Path(path).name
    return name in DEP_FILES or (name.startswith("requirements") and name.endswith(".txt"))


def changed_dep_files(repo, paths, base=None):
    out = {}
    for p in paths:
        if is_dep_file(p):
            old = _git(repo, "show", f"{base or 'HEAD'}:{p}")
            out[p] = (old.stdout if old.returncode == 0 else "", _git(repo, "show", f":{p}").stdout)
    return out


def staged_signoffs(repo):
    """Sign-offs as staged, so an override only counts if it is recorded in the commit."""
    r = _git(repo, "show", f":{SIGNOFFS}")
    try:
        return {s["id"]: s for s in json.loads(r.stdout)} if r.returncode == 0 else {}
    except (ValueError, KeyError, TypeError):
        raise RuntimeError(f"{SIGNOFFS} is damaged. Fix or delete it.") from None


def redacted_files(root, sections, findings):
    """{path: [lines]} of staged files with detected secrets removed: safe to send, cache and show."""
    # A symlink could point at a private file outside the project, so its target is never read.
    files = {p: [""] if (root / p).is_symlink() else
             (root / p).read_text(encoding="utf-8", errors="replace").split("\n")
             for p in {s["path"] for s in sections}}
    for f in findings:
        lines = files.get(f["path"])
        if lines is None or not f["line"]:
            continue
        if f["layer"] == "secrets":
            for n in range(f["line"], min(f["end_line"], len(lines)) + 1):
                lines[n - 1] = "[REDACTED]"
        elif f["rule"] in PASSWORD_RULES:
            lines[f["line"] - 1] = STRING.sub('"[REDACTED]"', lines[f["line"] - 1])
    return files


def merge_ai(findings, ai):
    """Attach an AI finding to the rule finding on the same line: one problem, one sign-off."""
    by_line = {(f["path"], f["line"]): f for f in findings if f["layer"] == "code"}
    for a in ai:
        f = by_line.get((a["path"], a["line"])) if a["line"] else None
        if f is None:
            findings.append(a)
            if a["line"]:
                by_line[a["path"], a["line"]] = a
        else:
            f["ai_risk"] = "red" if "red" in (a["rule"], f.get("ai_risk")) else "yellow"
            f["explain"] = " ".join(filter(None, (f.get("explain"), a["message"])))
            f["fix"] = " ".join(filter(None, (f.get("fix"), a["fix"])))


def severity(f, added):
    """'red', 'yellow' or None (drop) for one finding."""
    if f["rule"] == "skipped":
        return "yellow"
    if f["layer"] == "packages":
        return "red" if f["rule"] == "package-not-found" else "yellow"
    who = added.get(f["path"], {}).get(f["line"])
    if who is None:
        return None  # line not added by this commit
    if f["layer"] == "secrets" or f.get("ai_risk") == "red":
        return "red"
    if f["layer"] == "ai-review":
        return f["rule"]
    if f["rule"] in checks.LOW_CONFIDENCE_RULES:
        return "yellow"
    return "red" if who in ("ai", "mixed") else "yellow"


def finding_id(f, sections):
    """Changes whenever the surrounding function changes, so a sign-off never covers new code."""
    s = next((s for s in sections if s["path"] == f["path"] and f["line"]
              and s["start_line"] <= f["line"] <= s["end_line"]), None)
    where = [f["line"] - s["unit_start"], s["name"], s["code_hash"]] if s else [f.get("package") or f["message"]]
    return short_hash(json.dumps([f["path"], f["layer"], f["rule"], f.get("ai_risk"), where]))[:8]


def run_gate(repo=".", everything=False):
    repo = Path(repo)
    base = empty_tree(repo) if everything else None
    sections = find_sections(repo, base)
    signoff_edits = [s for s in sections if s["path"] == SIGNOFFS]
    sections = [s for s in sections if s["path"] != SIGNOFFS]
    added = {}
    for s in sections:
        for n in range(s["start_line"], s["end_line"] + 1):
            added.setdefault(s["path"], {})[n] = s["contributor"]
    paths = staged_paths(repo, base)
    if everything:
        paths = [p for p in paths if p in added or is_dep_file(p)]
    signoffs = staged_signoffs(repo)
    findings = []
    if paths:
        with tempfile.TemporaryDirectory(prefix="aigate-") as tmp, ThreadPoolExecutor() as pool:
            root = Path(tmp)
            export_staged(repo, paths, root)
            slow = [pool.submit(checks.known_vulns, root, paths),
                    pool.submit(checks.new_packages, changed_dep_files(repo, paths, base))]
            findings += checks.secrets(root)
            secrets_scanned = not any(f["rule"] == "skipped" for f in findings)
            findings += checks.python_rules(root, paths)
            files = redacted_files(root, sections, findings)
            if secrets_scanned:
                ai = review(sections, files, state_file(repo, "aigate-cache.json"))
            else:
                ai = [{"layer": "ai-review", "path": None, "line": None, "rule": "skipped",
                       "message": "AI review did not run: code is only sent after the secrets scan."}]
            merge_ai(findings, ai)
            for job in slow:
                findings += job.result()
    for f in findings:
        f["severity"] = severity(f, added)
        f["id"] = finding_id(f, sections)
        if f["severity"] == "red" and f["id"] in signoffs:
            f["severity"], f["signoff"] = "reviewed", signoffs[f["id"]]
    if any(s["contributor"] != "unknown" for s in signoff_edits):
        findings.append({"layer": "sign-off", "path": SIGNOFFS, "line": None, "rule": "written-by-ai",
                         "message": "An AI agent edited the sign-off file. Only a person may sign off.",
                         "severity": "red", "id": None})
    findings = [f for f in findings if f["severity"]]
    order = {"red": 0, "yellow": 1, "reviewed": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["path"] or "", f["line"] or 0))
    if paths:
        for s in sections:  # from here on only the redacted text is stored or shown
            s["lines"] = files[s["path"]][s["start_line"] - 1:s["end_line"]]
        state_file(repo, "aigate-last.json").write_text(
            json.dumps({"sections": sections, "findings": findings}), encoding="utf-8")
    return sections, findings
