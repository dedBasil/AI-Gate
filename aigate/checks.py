"""The rule-based check layers. Each returns a list of findings:

    {"layer", "path", "line" (int or None), "rule", "message"}

Severity is decided later by gate.py, which knows who wrote each line.
A layer whose tool is missing returns a single "skipped" finding instead of
silently passing.
"""
import json
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from aigate.common import find_tool

# Ruff S rules that fire on harmless code too (Bandit rates them low severity):
# any subprocess call, imports of risky modules, try/except/pass, non-crypto random,
# any opened URL, any MD5/SHA-1. They only warn, unless the AI review calls that line dangerous.
LOW_CONFIDENCE_RULES = {"S110", "S112", "S310", "S311", "S324", "S403", "S404", "S603", "S607"} | {f"S4{n:02}" for n in range(5, 16)}

NEW_PACKAGE_DAYS = 30  # shortcut: no published standard for "too new"; tune after real-world testing


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")


def _skipped(layer, tool, failed=None):
    """No result is not a clean result: say so when a tool is missing or crashed."""
    return [{"layer": layer, "path": None, "line": None, "rule": "skipped",
             "message": f"{tool} failed, so this check did not run: {failed.stderr.strip()[-300:]}" if failed else
                        f"{tool} not found, so this check did not run. Install it to enable it."}]


def secrets(root):
    """Layer 1: gitleaks over the exported staged files."""
    exe = find_tool("gitleaks")
    if not exe:
        return _skipped("secrets", "gitleaks")
    r = _run([exe, "dir", str(root), "--report-format", "json", "--report-path", "-",
              "--no-banner", "--exit-code", "0", "--log-level", "error"])
    if r.returncode != 0 or not r.stdout.strip():
        return _skipped("secrets", "gitleaks", r)
    return [{"layer": "secrets", "path": Path(f["File"]).resolve().relative_to(root.resolve()).as_posix(),
             "line": f["StartLine"], "end_line": f["EndLine"], "rule": f["RuleID"], "message": f["Description"]}
            for f in json.loads(r.stdout) or []]


def python_rules(root, paths):
    """Layer 2 (Python): Ruff's security (S) rules, which are ports of Bandit's checks."""
    py = [p for p in paths if p.endswith(".py")]
    if not py:
        return []
    exe = find_tool("ruff")
    if not exe:
        return _skipped("code", "ruff")
    # --isolated: same rules whatever the project's own ruff config says. S101 (assert) is test noise.
    found = []
    for i in range(0, len(py), 100):  # Windows limits the length of a command
        r = _run([exe, "check", "--isolated", "--select", "S", "--ignore", "S101", "--output-format", "json",
                  "--no-cache", "--exit-zero", *[str(root / p) for p in py[i:i + 100]]])
        if r.returncode != 0 or not r.stdout.strip():
            return _skipped("code", "ruff", r)
        found += json.loads(r.stdout)
    return [{"layer": "code", "path": Path(f["filename"]).resolve().relative_to(root.resolve()).as_posix(),
             "line": f["location"]["row"], "rule": f["code"], "message": f["message"]}
            for f in found]


# ---- Layer 3: packages ------------------------------------------------------

REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def requirement_names(text):
    names = set()
    for line in (text or "").splitlines():
        line = line.split("#")[0].strip()
        if line and not line.startswith("-"):
            m = REQ_NAME.match(line)
            if m:
                names.add(m[1].lower().replace("_", "-"))
    return names


def npm_names(text):
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return set()
    return {n for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
            for n in (data.get(k) or {})}


def _get_json(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.load(r)


def package_status(eco, name):
    """Return (rule, message) for a problem with this package, or None if it looks fine."""
    q = urllib.parse.quote(name, safe="")
    registry = {"pypi": f"https://pypi.org/pypi/{q}/json", "npm": f"https://registry.npmjs.org/{q}"}[eco]
    try:
        _get_json(registry)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return ("package-not-found",
                    f"'{name}' does not exist on {eco}. AI tools invent package names; attackers register them.")
        return ("package-unchecked", f"could not check '{name}' on {eco} (HTTP {e.code}).")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return ("package-unchecked", f"could not check '{name}' on {eco}: offline? ({e})")
    try:  # deps.dev: when was the first version published?
        versions = _get_json(f"https://api.deps.dev/v3/systems/{eco}/packages/{q}").get("versions", [])
        dates = [v["publishedAt"] for v in versions if v.get("publishedAt")]
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None  # registry says it exists; age is a bonus signal
    if dates:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(min(dates).replace("Z", "+00:00"))).days
        if age < NEW_PACKAGE_DAYS:
            return ("package-new", f"'{name}' was first published {age} days ago. New packages are how "
                                   "attackers exploit AI-invented names; check it is the one you meant.")
    return None


def new_packages(changed):
    """Layer 3a: packages added in this commit that do not exist or are suspiciously new.

    changed: {path: (old_text, new_text)} for staged dependency files.
    """
    out = []
    for path, (old, new) in changed.items():
        name = Path(path).name
        if name.startswith("requirements") and name.endswith(".txt"):
            eco, added = "pypi", requirement_names(new) - requirement_names(old)
        elif name == "package.json":
            eco, added = "npm", npm_names(new) - npm_names(old)
        else:
            continue
        for pkg in sorted(added):
            problem = package_status(eco, pkg)
            if problem:
                out.append({"layer": "packages", "path": path, "line": None,
                            "package": pkg, "rule": problem[0], "message": problem[1]})
    return out


def known_vulns(root, paths):
    """Layer 3b: OSV-Scanner on changed manifests and lockfiles.

    --no-resolve matters: without it, one non-existent package aborts the whole scan.
    """
    manifests = [p for p in paths if Path(p).name in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock",
                                                       "poetry.lock", "Pipfile.lock")
                 or (Path(p).name.startswith("requirements") and p.endswith(".txt"))]
    if not manifests:
        return []
    exe = find_tool("osv-scanner")
    if not exe:
        return _skipped("packages", "osv-scanner")
    args = [a for p in manifests for a in ("-L", str(root / p))]
    r = _run([exe, "scan", "source", *args, "--no-resolve", "--format", "json"])
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return [{"layer": "packages", "path": None, "line": None, "rule": "skipped",
                 "message": f"osv-scanner failed: {r.stderr.strip()[-300:]}"}]
    out = []
    for res in data.get("results", []):
        path = Path(res["source"]["path"]).resolve().relative_to(root.resolve()).as_posix()
        for p in res.get("packages", []):
            vulns = p.get("vulnerabilities") or []
            if vulns:
                pkg = p["package"]
                ids = ", ".join(v["id"] for v in vulns[:3]) + (" ..." if len(vulns) > 3 else "")
                out.append({"layer": "packages", "path": path, "line": None, "rule": "known-vulnerability",
                            "message": f"{pkg['name']} {pkg['version']}: {len(vulns)} known "
                                       f"vulnerabilities ({ids}). Upgrade it."})
    return out
