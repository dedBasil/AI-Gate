"""The page to browse AI-written code: every piece with its passport, human reviews and automatic checks."""
import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from aigate.history import project_map

HUMAN = {
    "issue": ("Problem reported", "A person looked at this and reported a problem."),
    "needs": ("Needs human review", "No person has marked this as read yet."),
    "changed": ("Changed since review", "A person read an earlier version, not this one."),
    "read": ("Read by a human", "A person marked this exact version as read."),
}
STATES = {
    "blocked": ("Possible problem", "The automatic check found something that looks dangerous."),
    "warned": ("Something to look at", "The automatic check pointed something out."),
    "never": ("Not checked", "There is no record of an automatic check."),
    "changed": ("Changed since check", "An earlier version was checked. This one was not."),
    "partly": ("Partly checked", "Only the lines changed in a commit were checked, not the whole piece."),
    "signed": ("Risk accepted", "The automatic check found a problem and a person accepted the risk."),
    "checked": ("Nothing found", "The automatic check found nothing. That is not proof that it is safe."),
}
WRITERS = {"ai": "AI-written", "mixed": "Partly AI-written"}
SOURCES = {"hook": "Recorded while the agent was writing it", "run": "Recorded during an agent run",
           "commit": "The commit is signed by the agent, so a person may have written some of it"}

CSS = """
:root{color-scheme:light dark;--bg:light-dark(#fff,#0e1116);--ink:light-dark(#12151b,#eceff4);
--dim:light-dark(#59606e,#9ba4b3);--line:light-dark(#d5dae2,#2b313c);--soft:light-dark(#f1f3f6,#181d25);
--hit:light-dark(#fbd9dc,#5a1a22);--issue:#a80f1f;--needs:#b8480c;--changed:#806000;--read:#0b6a56}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
button,input,textarea{font:inherit;color:inherit}button{cursor:pointer}p{margin:4px 0}.dim{color:var(--dim)}
:focus-visible{outline:3px solid light-dark(#1d5fd0,#7fb0ff);outline-offset:1px}
header{padding:28px 24px 18px;border-bottom:1px solid var(--line)}h1{font-size:32px;line-height:1.15;margin:0 0 4px}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-top:12px}.row>b{min-width:120px;font-weight:600}
button{border:1px solid var(--dim);background:var(--bg);padding:4px 10px}button:hover{border-color:var(--ink)}
button[aria-pressed=true],button.main{background:var(--ink);color:var(--bg);border-color:var(--ink)}
input,textarea{padding:6px 10px;border:1px solid var(--dim);background:var(--bg);width:min(460px,100%)}
textarea{display:block;width:100%;font:13.5px/1.5 Consolas,monospace;resize:vertical}
details{margin-top:14px;max-width:860px}summary{cursor:pointer;font-weight:600}details p{margin:8px 0}
i.s{display:inline-block;width:11px;height:11px;margin-right:7px;background:var(--c)}
main{display:grid;grid-template-columns:minmax(300px,5fr) 7fr;align-items:start}
#list{padding:0 0 60px;border-right:1px solid var(--line);min-height:60vh}
#list h2{font-size:15px;margin:0;padding:22px 24px 6px;overflow-wrap:anywhere}#list h2 span{font-weight:400}
.piece{display:block;width:100%;text-align:left;border:0;background:none;padding:8px 24px;overflow-wrap:anywhere}
.piece:hover{background:var(--soft)}.piece[aria-current=true]{background:var(--soft);box-shadow:inset 5px 0 var(--c)}
.piece b,.piece span{display:block}.tags{font-size:13.5px;color:var(--dim)}
#detail{position:sticky;top:0;max-height:100vh;overflow:auto;padding:22px 28px 60px;overflow-wrap:anywhere}
#detail h2{font-size:24px;margin:0}#detail h3{font-size:16px;margin:26px 0 4px}
.pass{border:1px solid var(--line);border-top:8px solid var(--c);padding:16px 20px 18px}
.id{font:600 27px/1.2 Consolas,monospace;margin:0 0 10px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 18px;margin:14px 0 0}dt{color:var(--dim)}dd{margin:0}
.tag{display:inline-block;background:var(--c);color:#fff;padding:3px 10px;margin-top:10px}
.p{border-top:1px solid var(--line);padding:10px 0}.act{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
code{font:13.5px/1.6 Consolas,monospace}
pre{background:var(--soft);padding:12px 0;margin:6px 0 0;overflow-x:auto}pre code{display:block;width:max-content;min-width:100%}
pre div{padding:0 14px;white-space:pre}pre .hit{background:var(--hit)}pre span{color:var(--dim);user-select:none}
#back{display:none}
@media(max-width:820px){main{display:block}#list{border-right:0;min-height:0}
#detail{position:static;max-height:none;border-top:4px solid var(--ink);padding:18px 16px 60px}
#back{display:inline-block;margin-bottom:14px}}
"""

# Everything from the project goes in through textContent, never as HTML.
JS = r"""
const D = JSON.parse(document.getElementById('data').textContent), $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls;
  if (text != null) e.textContent = text; return e; };
const color = (e, p) => { e.style.setProperty('--c', `var(--${p.human})`); return e; };
const H = Object.keys(D.humans), S = Object.keys(D.states), on = {human: new Set(), state: new Set()};
let group = 'human', picked = null, trace = null;  // trace: Map(piece -> error lines) while looking up an error
const GROUPS = {
  human: ['Human review', p => p.human, p => D.humans[p.human], p => H.indexOf(p.human)],
  state: ['Automatic check', p => p.state, p => D.states[p.state], p => S.indexOf(p.state)],
  commit: ['Commit', p => p.commit ? p.commit.id : '', p => p.commit ? [p.commit.summary,
    `${p.commit.id}, ${p.commit.date}`] : ['Not committed yet', 'Staged changes'], p => p.commit ? -p.commit.time : -Infinity],
  file: ['File', p => p.path, p => [p.path, ''], () => 0],
};
function chips(id, names, key) {
  const box = $(id), set = on[key];
  box.replaceChildren(box.firstElementChild);
  for (const [k, [name]] of Object.entries(names)) {
    const n = D.pieces.filter(p => p[key] === k).length;
    if (!n && !set.has(k)) continue;
    const b = el('button');
    if (key === 'human') b.append(color(el('i', 's'), {human: k}));
    b.append(`${name} ${n}`);
    b.setAttribute('aria-pressed', set.has(k));
    b.onclick = () => { set.has(k) ? set.delete(k) : set.add(k); draw(); };
    box.append(b);
  }
}
function draw() {
  chips('human', D.humans, 'human'); chips('state', D.states, 'state');
  const read = D.pieces.filter(p => p.human === 'read').length;
  $('title').textContent = D.pieces.length ? `${read} of ${D.pieces.length} pieces of AI code read by a human`
    : 'No AI-written code recorded yet';
  const q = $('q').value.trim().toLowerCase();
  const [, key, head, rank] = trace ? ['', () => '', () => ['AI code in this error', 'Not read by a human first'],
    p => p.human === 'read' ? 1 : 0] : GROUPS[group];
  const shown = D.pieces.filter(p => (!trace || trace.has(p)) && (!on.human.size || on.human.has(p.human))
    && (!on.state.size || on.state.has(p.state)) && (!q || p.text.includes(q)));
  shown.sort((a, b) => rank(a) - rank(b) || (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0)
    || H.indexOf(a.human) - H.indexOf(b.human) || S.indexOf(a.state) - S.indexOf(b.state) || a.n - b.n);
  const list = $('list'); list.replaceChildren();
  let last = null;
  for (const p of shown) {
    if (key(p) !== last) {
      last = key(p);
      const [title, sub] = head(p), h = el('h2', '', `${title} (${shown.filter(x => key(x) === last).length})`);
      if (sub) h.append(el('br'), el('span', 'dim', sub));
      list.append(h);
    }
    const b = color(el('button', 'piece'), p), tags = el('span', 'tags');
    const parts = [D.humans[p.human][0], p.path];
    if (['blocked', 'warned'].includes(p.state)) parts.push(D.states[p.state][0].toLowerCase());
    if (trace) parts.push(`error at line ${trace.get(p).join(', ')}`);
    tags.append(color(el('i', 's'), p), parts.join(', '));
    b.append(el('b', '', p.title), tags);
    b.setAttribute('aria-current', p === picked);
    b.onclick = () => { show(p); draw(); if (innerWidth <= 820) $('detail').scrollIntoView(); };
    list.append(b);
  }
  if (!shown.length) list.append(el('h2', '', trace ? 'No AI-written code in this error.' : 'Nothing matches.'));
  $('count').textContent = `Showing ${shown.length} of ${D.pieces.length}`;
  return shown;
}
function reviewForm(p) {
  if (!D.token) return [el('p', 'dim', 'This is a read-only copy. To add a review, run: python -m aigate.cli open')];
  const label = el('label', '', 'Note (needed when you report a problem)'), note = el('textarea'), msg = el('p');
  note.rows = 2; note.id = 'note'; label.htmlFor = 'note'; msg.setAttribute('role', 'alert');
  const send = async verdict => {
    if (verdict === 'issue' && !note.value.trim()) { msg.textContent = 'Write what is wrong first.'; note.focus(); return; }
    try {
      const r = await fetch('/review', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Token': D.token},
        body: JSON.stringify({passport: p.passport, code_hash: p.code_hash, verdict, note: note.value})});
      if (!r.ok) throw 0;
      const a = await r.json();
      for (const x of D.pieces) if (x.passport === p.passport) { x.reviews.push(a.review); x.human = a.human; }
      show(p); draw();
    } catch { msg.textContent = 'Not saved. Is aigate still running in your terminal? Reload this page and try again.'; }
  };
  const ok = el('button', 'main', "I've read this"), bad = el('button', '', "Something's wrong"), act = el('div', 'act');
  ok.onclick = () => send('read'); bad.onclick = () => send('issue');
  act.append(ok, bad);
  return [label, note, act, msg];
}
function show(p) {
  picked = p;
  const d = $('detail'), back = el('button', '', 'Back to the list'), pass = color(el('div', 'pass'), p), dl = el('dl');
  back.id = 'back'; back.onclick = () => $('list').scrollIntoView();
  const w = p.written || {};
  for (const [k, v] of [['Written by', [w.model, w.tool].filter(Boolean).join(' in ') || 'an AI tool'],
    ['Written on', (w.at || '').slice(0, 10) || 'unknown'], ['How we know', D.sources[w.source] || 'unknown'], ['Now', D.writers[p.who]],
    ['Lives in', `${p.path}, lines ${p.start} to ${p.start + p.lines - 1}`],
    ['Last commit', p.commit ? `${p.commit.summary} (${p.commit.id}, ${p.commit.date})` : 'Not committed yet']])
    dl.append(el('dt', '', k), el('dd', '', v));
  pass.append(el('p', 'id', p.passport), el('h2', '', p.title));
  if (p.label) pass.append(el('p', '', p.label));
  pass.append(color(el('span', 'tag', D.humans[p.human][0]), p), dl);
  d.replaceChildren(back, pass, el('h3', '', 'Code'));
  if (!p.code.length) d.append(el('p', 'dim', 'Hidden: the secrets scan did not run, so secrets could not be removed first.'));
  else {
    const pre = el('pre'), code = el('code'), hits = new Set([...p.hits, ...(trace && trace.get(p) || [])]);
    p.code.forEach((line, i) => { const n = p.start + i, r = el('div', hits.has(n) ? 'hit' : '');
      r.append(el('span', '', String(n).padStart(4) + '  '), line); code.append(r); });
    pre.append(code); d.append(pre);
  }
  d.append(el('h3', '', 'Automatic check'), el('p', '', `${D.states[p.state][0]}. ${D.states[p.state][1]}`));
  for (const x of p.problems) {
    const box = el('div', 'p'); box.append(el('p', '', x.message));
    if (x.signoff) box.append(el('p', '', `Accepted by ${x.signoff.reviewer}: ${x.signoff.reason}`));
    else if (x.fix) { const f = el('p'); f.append(el('strong', '', 'Fix: '), x.fix); box.append(f); }
    d.append(box);
  }
  d.append(el('h3', '', 'Human review'), el('p', 'dim', D.humans[p.human][1] + ' Anyone on the team can review it.'));
  for (const r of [...p.reviews].reverse()) {
    const box = el('div', 'p');
    box.append(el('p', '', `${r.verdict === 'read' ? 'Read' : 'Problem reported'} by ${r.by}, ${r.at.slice(0, 10)}`
      + (r.code_hash === p.code_hash ? '' : ' (earlier version)')));
    if (r.note) box.append(el('p', '', r.note));
    d.append(box);
  }
  d.append(...reviewForm(p)); d.scrollTop = 0;
}
function lookUp() {
  const text = $('error').value.replaceAll('\\', '/'), found = [];
  for (const m of text.matchAll(/"([^"\n]+)", line (\d+)/g)) found.push([m[1], +m[2]]);
  for (const m of text.matchAll(/([\w.\-\/]+\.\w+):(\d+)/g)) found.push([m[1], +m[2]]);
  const map = new Map(); let inAi = 0;
  for (const [path, line] of found) {
    const hit = D.pieces.filter(p => (path === p.path || path.endsWith('/' + p.path) || p.path.endsWith('/' + path))
      && line >= p.start && line < p.start + p.lines);
    if (hit.length) inAi++;
    for (const p of hit) map.set(p, [...new Set([...(map.get(p) || []), line])]);
  }
  $('found').textContent = !found.length ? 'No file names with line numbers found. Paste the full error, including the lines that name files.'
    : `The error names ${found.length} place${found.length === 1 ? '' : 's'} in code. ${inAi} ${inAi === 1 ? 'is' : 'are'} in AI-written code.`
      + (inAi < found.length ? ' The rest has no AI recorded: people, libraries, or code from before tagging. Check that too.' : '');
  trace = found.length ? map : null;
  $('clear').hidden = !trace;
  const first = draw()[0];
  if (trace && first) { show(first); draw(); }
}
for (const [k, g] of Object.entries(GROUPS)) {
  const b = el('button', '', g[0]);
  b.setAttribute('aria-pressed', k === group);
  b.onclick = () => { group = k; for (const x of $('group').querySelectorAll('button')) x.setAttribute('aria-pressed', x === b); draw(); };
  $('group').append(b);
}
D.pieces.forEach((p, n) => { p.n = n; p.text = [p.passport, p.title, p.path, p.label, p.commit && p.commit.summary,
  ...p.problems.map(x => x.message), ...p.reviews.map(r => r.note), ...p.code].join('\n').toLowerCase(); });
$('q').oninput = draw;
$('look').onclick = lookUp;
$('clear').onclick = () => { trace = null; $('error').value = $('found').textContent = ''; $('clear').hidden = true; if (picked) show(picked); draw(); };
const first = draw()[0];
if (first) { show(first); draw(); }
"""


def _title(s):
    if s["name"]:
        return s["name"]
    return "Code outside functions" if s["path"].endswith(".py") else s["path"].rsplit("/", 1)[-1]


def _piece(s):
    c, problems = s["commit"], s.get("problems", [])
    return {"passport": s["passport"], "code_hash": s["code_hash"], "name": s["name"], "title": _title(s),
            "path": s["path"], "start": s["start_line"], "lines": s["end_line"] - s["start_line"] + 1,
            "code": s["lines"], "who": s["contributor"], "written": s["written"], "human": s["human"],
            "reviews": s["reviews"], "state": s["state"], "label": s.get("label"),
            "problems": [{k: p.get(k) for k in ("message", "fix", "signoff")} for p in problems],
            "hits": [s["unit_lines"][p["at"]] for p in problems
                     if p.get("at") is not None and p["at"] < len(s["unit_lines"])],
            "commit": c and {"id": c["id"], "summary": c["summary"], "time": c["committer-time"],
                             "date": datetime.fromtimestamp(c["committer-time"], timezone.utc).date().isoformat()}}


def load_pieces(repo):
    files, _ = project_map(repo)
    return [_piece(s) for ss in files.values() for s in ss if s["contributor"] != "unknown"]


def page(repo, pieces, token=None):
    """token: lets the page save reviews through serve.py. Without it the page is a read-only copy."""
    # "<" is escaped so that code containing </script> cannot end the data block
    data = json.dumps({"pieces": pieces, "humans": HUMAN, "states": STATES, "writers": WRITERS, "sources": SOURCES,
                       "token": token}).replace("<", "\\u003c")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>AI code passports</title>
<meta name="viewport" content="width=device-width"><style>{CSS}</style></head><body><header>
<h1 id="title"></h1>
<p class="dim">{escape(Path(repo).resolve().name)}. Every piece of AI-written code has its own passport. Anyone can review any of them.</p>
<details><summary>Something broke? Find the AI code behind it</summary>
<p><label for="error">Paste the full error message</label></p><textarea id="error" rows="6" spellcheck="false"></textarea>
<div class="act"><button class="main" id="look">Find the code</button><button id="clear" hidden>Back to all code</button></div>
<p id="found" role="status"></p></details>
<div class="row" id="group" role="group" aria-label="Organize by"><b>Organize by</b></div>
<div class="row" id="human" role="group" aria-label="Human review"><b>Human review</b></div>
<div class="row" id="state" role="group" aria-label="Automatic check"><b>Automatic check</b></div>
<div class="row"><b><label for="q">Search</label></b><input id="q" type="search" placeholder="Passport ID, function, file, note or code">
<span class="dim" id="count" role="status"></span></div></header>
<main><div id="list"></div><div id="detail"></div></main>
<script type="application/json" id="data">{data}</script><script>{JS}</script></body></html>"""


def build_report(repo):
    return page(repo, load_pieces(repo))
