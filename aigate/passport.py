"""An identity for every piece of AI-written code, and the human reviews attached to it.

The id is worked out from where a piece first appeared, so every clone gets the same one without a
central list. Check records and reviews remember it, which keeps it stable when the code is edited or
an unchanged function moves to another file. Renaming a function gives it a new passport.
"""
import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from aigate.common import TRACE_DIR, line_hash, short_hash, trace_hashes
from aigate.gate import _git
from aigate.sections import file_sections

REVIEWS_DIR = f"{TRACE_DIR}/reviews"
VERDICTS = ("read", "issue")


def load_json_dir(folder):
    out = []
    for f in Path(folder).glob("*.json"):
        try:
            out.append(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue  # one damaged file must not hide the others
    return out


def load_reviews(repo):
    return sorted(load_json_dir(Path(repo) / REVIEWS_DIR), key=lambda r: r["at"])


def write_record(folder, record):
    """One file per record, so teammates never get merge conflicts."""
    folder.mkdir(parents=True, exist_ok=True)
    name = f"{record['at'][:19].replace(':', '')}-{uuid.uuid4().hex[:8]}.json"
    (folder / name).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def save_review(repo, piece, verdict, note):
    review = {"at": now(), "by": _git(repo, "config", "user.name").stdout.strip() or "unknown",
              "verdict": verdict, "note": note, "passport": piece["passport"], "path": piece["path"],
              "name": piece["name"], "code_hash": piece["code_hash"]}
    write_record(Path(repo) / REVIEWS_DIR, review)
    return review


def human_state(piece, reviews):
    """'read' | 'issue' (someone reported a problem) | 'changed' (reviewed before the last edit) | 'needs'."""
    current = [r for r in reviews if r["code_hash"] == piece["code_hash"]]
    return current[-1]["verdict"] if current else "changed" if reviews else "needs"


def _new_id(path, name, n):
    h = short_hash(json.dumps([path, name, n])).upper()
    return f"AI-{h[:4]}-{h[4:8]}"


def assign(repo, files, records):
    """{(path, first line): passport id} for the AI-written pieces in files, {path: [sections]}.

    records: earlier checks and reviews, oldest first.
    """
    exact, place, text = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in reversed([r for r in records if r.get("passport")]):  # newest first
        exact[r["path"], r["name"], r["code_hash"]].append(r["passport"])
        place[r["path"], r["name"]].append(r["passport"])
        if r["name"]:
            text[r["name"], r["code_hash"]].append(r)
    taken = {i for ids in place.values() for i in ids}
    ids, used, todo = {}, set(), []

    def take(s, candidates):
        found = next((i for i in candidates if i not in used), None)
        if found:
            ids[s["path"], s["unit_start"]] = found
            used.add(found)
        return found

    for s in (s for ss in files.values() for s in ss if s["contributor"] != "unknown"):
        if (s["path"], s["unit_start"]) not in ids and not take(s, exact[s["path"], s["name"], s["code_hash"]]):
            todo.append(s)
    for s in todo:
        if (s["path"], s["unit_start"]) in ids or take(s, place[s["path"], s["name"]]):  # edited in place
            continue
        if take(s, (r["passport"] for r in text[s["name"], s["code_hash"]] if not _still_there(repo, r))):
            continue
        n = 0
        while _new_id(s["path"], s["name"], n) in used | taken:
            n += 1
        take(s, [_new_id(s["path"], s["name"], n)])
    return ids


def _still_there(repo, r):
    source = _git(repo, "show", f":{r['path']}")
    return source.returncode == 0 and any(
        t["name"] == r["name"] and t["code_hash"] == r["code_hash"]
        for t in file_sections(r["path"], source.stdout, set()))


def add_origins(repo, files):
    """Set section["written"]: when and by which tool and model most of its lines were written."""
    traces = defaultdict(list)
    for t in sorted(load_json_dir(Path(repo) / TRACE_DIR), key=lambda t: t.get("timestamp", "")):
        meta = t.get("metadata", {}).get("dev.aigate", {})
        origin = {"at": t.get("timestamp"), "tool": t.get("tool", {}).get("name"), "model": meta.get("model"),
                  "source": meta.get("source", "hook")}
        for path, found in trace_hashes(t).items():
            traces[path].append((origin, found))
    for path, sections in files.items():
        for s in sections:
            lines = {line_hash(l) for l in s["lines"] if l.strip()}
            s["written"] = max(traces[path], key=lambda t: len(lines & t[1]), default=(None,))[0]
