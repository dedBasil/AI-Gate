"""Find the AI-written sections in the staged changes.

A section is a run of added lines inside one function (Python), or one block of
added lines (everything else). It is tagged by comparing its lines with the line
hashes in .ai-trace records:
  ai      - every meaningful line was written by an agent
  mixed   - some were
  unknown - none were recorded (could be a human, or an agent without the hook)
"""
import ast
import json
import re
import subprocess
import warnings
from collections import Counter
from itertools import groupby
from pathlib import Path

from aigate.common import TRACE_DIR, line_hash, short_hash, trace_hashes

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_diff(text):
    """Parse `git diff -U0` output into [{path, start, lines}] blocks of added lines."""
    blocks, path, block, left = [], None, None, 0
    for line in text.split("\n"):
        if left and line.startswith("+"):  # counted, because added code may itself look like a "+++ " header
            block["lines"].append(line[1:])
            left -= 1
        elif line.startswith("+++ "):
            p = line[4:]
            # shortcut: paths git quotes (tabs, newlines in names) are not unquoted
            path = None if p == "/dev/null" else (p[2:] if p.startswith("b/") else p)
        elif line.startswith("@@") and path:
            hunk = HUNK.match(line)
            block, left = {"path": path, "start": int(hunk[1]), "lines": []}, int(hunk[2] or 1)
            blocks.append(block)
    return [b for b in blocks if b["lines"]]  # drop pure deletions


def empty_tree(repo):
    """Id of an empty project: compared with it, every line in the repository counts as added."""
    return subprocess.run(["git", "hash-object", "-t", "tree", "--stdin"], cwd=repo, input="",
                          capture_output=True, text=True).stdout.strip()


def staged_blocks(repo, base=None):
    r = subprocess.run(
        ["git", "-c", "core.quotePath=false", "diff", "--cached", "-U0",
         "--no-color", "--no-ext-diff", *([base] if base else [])],
        cwd=repo, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError(f"cannot read staged changes in '{Path(repo).resolve()}'. "
                           f"Is it a git repository? Run this inside one, or pass --repo <path>.")
    return parse_diff(r.stdout)


def python_units(source):
    """{line number: (name, first line, last line)} for every line of the file.

    Methods are their own unit; the rest of a class body is "class X". Decorators and the
    comments right above belong to the function. Each stretch of code between functions is a
    unit without a name. Empty if the file does not parse.
    """
    source = source.lstrip("\ufeff")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    lines, units = source.split("\n"), {}

    def mark(node, name):
        start = min(n.lineno for n in (node, *node.decorator_list))
        while start > 1 and lines[start - 2].lstrip().startswith("#"):
            start -= 1
        units.update(dict.fromkeys(range(start, node.end_lineno + 1), (name, start, node.end_lineno)))

    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    for node in tree.body:
        if isinstance(node, functions):
            mark(node, node.name + "()")
        elif isinstance(node, ast.ClassDef):
            mark(node, "class " + node.name)
            for child in node.body:
                if isinstance(child, functions):
                    mark(child, f"{node.name}.{child.name}()")
    for named, run in groupby(range(1, len(lines) + 1), key=units.__contains__):
        run = [n for n in run if lines[n - 1].strip()]
        if not named and run:
            units.update(dict.fromkeys(range(run[0], run[-1] + 1), (None, run[0], run[-1])))
    return units


def split_block(block, source):
    """Split one diff block where it crosses from one function to the next."""
    # shortcut: only Python is split; JS/TS needs a parser dependency, add one with the JS rules
    units = python_units(source) if block["path"].endswith(".py") else {}
    source_lines = source.split("\n")
    whole_file = (None, 1, len(source_lines))
    numbered = list(enumerate(block["lines"], block["start"]))
    for unit, run in groupby(numbered, key=lambda nl: units.get(nl[0]) if units else whole_file):
        run = list(run)
        while run and not run[-1][1].strip():
            run.pop()
        while run and not run[0][1].strip():
            run.pop(0)
        if not run:
            continue
        name, first, last = unit
        # The whole function, not just its changed lines: a sign-off covers all of it.
        # A class does not include its methods; they are units of their own.
        own = [n for n in range(first, last + 1)
               if source_lines[n - 1].strip() and (not units or units[n] == unit)]
        yield {"path": block["path"], "start_line": run[0][0], "end_line": run[-1][0], "name": name,
               "unit_start": first, "unit_end": last, "unit_lines": own,
               "code_hash": short_hash("\n".join(source_lines[n - 1] for n in own)),
               "lines": [l for _, l in run]}


def file_sections(path, source, ai_hashes):
    """Every function of one whole file, tagged like staged sections."""
    out, counts = [], line_counts(source)
    for s in split_block({"path": path, "start": 1, "lines": source.split("\n")}, source):
        s["contributor"] = classify(s["lines"], ai_hashes, counts)
        if s["contributor"]:
            out.append(s)
    return out


def load_ai_hashes(repo):
    """{path: set(line hashes written by AI)} from every trace record."""
    hashes = {}
    for f in sorted((Path(repo) / TRACE_DIR).glob("*.json")):
        try:
            rec = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue  # one corrupt record must not hide the others
        for path, found in trace_hashes(rec).items():
            hashes.setdefault(path, set()).update(found)
    return hashes


def line_counts(source):
    return Counter(line_hash(l) for l in source.split("\n"))


def classify(lines, ai_hashes, counts):
    """counts: how often each line occurs in the whole file (see line_counts)."""
    # Braces and blank lines say nothing about who wrote the block.
    meaningful = [l for l in lines if len(l.strip()) >= 3]
    if not meaningful:
        return None
    found = [h for h in map(line_hash, meaningful) if h in ai_hashes]
    if len(found) == len(meaningful):
        return "ai"
    # Lines like "return None" occur all over a file, so on their own they don't show who wrote this part.
    # Measured on a real project against git blame: 212 of 636 tags were wrong without this, 24 of 438 with it.
    return "mixed" if any(counts[h] == 1 for h in found) else "unknown"


def find_sections(repo=".", base=None):
    """Changed sections. With a base (see empty_tree): every section of the files with AI-written code."""
    ai = load_ai_hashes(repo)
    sections, sources, counts, added = [], {}, {}, {}
    for b in staged_blocks(repo, base):
        path = b["path"]
        if path.startswith(TRACE_DIR + "/") or (base and path not in ai):
            continue
        added.setdefault(path, set()).update(range(b["start"], b["start"] + len(b["lines"])))
        if path not in sources:
            sources[path] = subprocess.run(["git", "show", f":{path}"], cwd=repo, capture_output=True, text=True,
                                           encoding="utf-8", errors="replace").stdout
            counts[path] = line_counts(sources[path])
        for s in split_block(b, sources[path]):
            s["contributor"] = classify(s["lines"], ai.get(path, set()), counts[path])
            if s["contributor"]:
                sections.append(s)
    for s in sections:  # did this commit add the whole function, or change part of an existing one?
        s["whole"] = added[s["path"]].issuperset(s["unit_lines"])
    if base:
        with_ai = {s["path"] for s in sections if s["contributor"] != "unknown"}
        sections = [s for s in sections if s["path"] in with_ai]
    return sections
