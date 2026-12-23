from aigate.sections import parse_diff, python_units, split_block

SRC = '''import os

LIMIT = 3


# Reads a file.
@app.route("/a")
def a():

    return open("x")


class Box:
    size = 1

    async def get(self):
        def inner():
            return 1
        return inner()
'''


def split(source, path="m.py", start=1, end=None):
    lines = source.splitlines()[start - 1:end]
    return [(s["name"], s["start_line"], s["end_line"])
            for s in split_block({"path": path, "start": start, "lines": lines}, source)]


def test_one_section_per_function():
    assert split(SRC) == [(None, 1, 3), ("a()", 6, 10), ("class Box", 13, 14), ("Box.get()", 16, 19)]


def test_change_inside_one_function_knows_its_whole_function():
    block = {"path": "m.py", "start": 10, "lines": ['    return open("x")']}
    s, = split_block(block, SRC)
    assert (s["name"], s["start_line"], s["unit_start"], s["unit_end"]) == ("a()", 10, 6, 10)
    s2, = split_block(block, SRC.replace('"/a"', '"/b"'))
    assert s["code_hash"] != s2["code_hash"]     # an unchanged line in a changed function
    s3, = split_block(block, SRC.replace("size = 1", "size = 2"))
    assert s["code_hash"] == s3["code_hash"]     # another part of the file changed


def test_files_we_cannot_parse_stay_one_block():
    assert python_units("def broken(:\n") == {}
    assert split("def broken(:\n\nx = 1\n") == [(None, 1, 3)]
    assert split(SRC, path="m.js") == [(None, 1, 19)]


def test_code_that_looks_like_a_diff_header_cannot_hide_what_follows():
    diff = '--- a/a.py\n+++ b/a.py\n@@ -3 +3,3 @@\n-old\n+++ b/other.py\n+@@ -1 +1 @@\n+os.system(x)\n@@ -9,0 +12 @@\n+y = 1\n'
    assert parse_diff(diff) == [
        {"path": "a.py", "start": 3, "lines": ["++ b/other.py", "@@ -1 +1 @@", "os.system(x)"]},
        {"path": "a.py", "start": 12, "lines": ["y = 1"]}]
