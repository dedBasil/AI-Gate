import hashlib
import os
import shutil
import subprocess
import sysconfig
from pathlib import Path

TRACE_DIR = ".ai-trace"


def find_tool(name):
    """Path to a CLI tool, also looking where pip --user and `go install` put them
    (those folders are often missing from PATH on Windows). None if absent."""
    exe = name + (".exe" if os.name == "nt" else "")
    gopath = subprocess.run(["go", "env", "GOPATH"], capture_output=True, text=True).stdout.strip() \
        if shutil.which("go") else ""
    for p in (shutil.which(name),
              Path(sysconfig.get_path("scripts", f"{os.name}_user")) / exe,
              Path(gopath) / "bin" / exe if gopath else None):
        if p and Path(p).is_file():
            return str(p)
    return None


def trace_hashes(record):
    """{path: hashes of the lines the AI wrote} for one trace record."""
    meta = record.get("metadata", {}).get("dev.aigate", {})
    by_file = meta.get("file_line_hashes", {})
    return {f["path"]: set(by_file.get(f["path"], meta.get("line_hashes", []))) for f in record.get("files", [])}


def short_hash(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:16]


def line_hash(line):
    # Whitespace-insensitive so re-indenting AI code keeps its tag.
    return short_hash(line.strip())
