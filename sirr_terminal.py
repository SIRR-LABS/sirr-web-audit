"""Export a read-only, interactive local dashboard from verified audit history."""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import sirr_evidence as evidence
import sirr_intelligence as intelligence

VERSION = '0.4.0'
MAX_PAYLOAD = 8_000_000


def snapshot(db, limit=100):
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError('Limit must be 1–500')
    state = intelligence.verify(db)
    rows = []
    for row in db.execute('SELECT * FROM observations ORDER BY id DESC LIMIT ?', (limit,)):
        report, envelope = intelligence.decode(row)
        previous = db.execute('SELECT * FROM observations WHERE target=? AND id<? ORDER BY id DESC LIMIT 1',
                              (row['target'], row['id'])).fetchone()
        delta = evidence.compare(intelligence.decode(previous)[0], report) if previous else None
        counts = delta['counts'] if delta else dict.fromkeys(evidence.RANK, 0)
        severity = next((s for s in ('high', 'warning', 'info') if counts[s]), 'unchanged' if delta else 'baseline')
        rows.append({'id': row['id'], 'target': row['target'], 'imported_at': row['imported_at'],
                     'status': report.get('status'), 'severity': severity, 'counts': counts,
                     'previous_id': previous['id'] if previous else None,
                     'evidence_sha256': envelope['sha256'], 'chain_sha256': row['chain_hash'],
                     'changes': delta['changes'] if delta else [], 'report': report})
    return {'schema': 'sirr-terminal/1', 'version': VERSION, 'generated_at': datetime.now(timezone.utc).isoformat(),
            'integrity': state, 'target_count': db.execute('SELECT COUNT(DISTINCT target) FROM observations').fetchone()[0],
            'rows': rows, 'truncated': len(rows) < state['records']}


STYLE = '''*{box-sizing:border-box}body{margin:0;background:#0a111a;color:#dbe7ef;font:14px system-ui,sans-serif}header{padding:22px 30px;border-bottom:1px solid #304452;background:#101c27;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}h1{font:700 23px ui-monospace,monospace;letter-spacing:2px;margin:0;color:#56dfcc}h2{font-size:14px;letter-spacing:1px;margin:0 0 16px;color:#c7d8e2}small,.muted{color:#9aafbd}main{padding:24px 30px;max-width:1800px;margin:auto}.notice{border-left:3px solid #d2ad65;padding:12px;background:#18222d;margin-bottom:18px}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:18px 0}.metric,.panel{border:1px solid #2b404e;background:#101c27;padding:18px;min-width:0}.metric strong{display:block;font:28px ui-monospace,monospace;color:#56dfcc;margin-top:8px}.filters{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:16px}.filters label{display:grid;gap:5px;flex:1;min-width:150px}input,select,button{background:#0a111a;color:#dbe7ef;border:1px solid #405866;padding:9px;font:inherit;max-width:100%}button{cursor:pointer;color:#56dfcc}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #56dfcc}.work{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:14px}.scroll{overflow:auto;max-height:570px}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px 8px;border-bottom:1px solid #293b49;overflow-wrap:anywhere}th{color:#9aafbd;font-size:11px;position:sticky;top:0;background:#101c27}td button{border:0;padding:3px;background:transparent;text-align:left}tr.selected{background:#17323a}.high{color:#ff9292}.warning{color:#f1c06e}.info{color:#9bc4ef}.baseline,.unchanged{color:#56dfcc}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px ui-monospace,monospace;background:#09121b;padding:12px;border:1px solid #2b404e;max-height:350px;overflow:auto}.history{display:flex;flex-wrap:wrap;gap:5px;margin-bottom:16px}.history button{min-width:35px;padding:6px;border-bottom:3px solid currentColor}.history .high{color:#ff9292}.history .warning{color:#f1c06e}.history .info{color:#9bc4ef}footer{padding:16px 30px;color:#9aafbd;overflow-wrap:anywhere;font-size:12px}@media(max-width:850px){.work{grid-template-columns:1fr}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}main,header{padding:16px}}'''
SCRIPT = '''"use strict";
const data=JSON.parse(document.getElementById("payload").textContent);
const $=id=>document.getElementById(id);
const el=(tag,value,cls)=>{const x=document.createElement(tag);x.textContent=String(value??"—");if(cls)x.className=cls;return x;};
const rows=data.rows;
let selected=null;
for(const t of [...new Set(rows.map(r=>r.target))].sort()){const o=el("option",t);o.value=t;$("target").append(o);}
$("records").textContent=data.integrity.records;$("targets").textContent=data.target_count;
$("shown").textContent=rows.length;$("high").textContent=rows.filter(r=>r.severity==="high").length;
$("checkpoint").textContent=data.integrity.head_sha256;
$("stamp").textContent=data.generated_at;
$("scope").textContent=data.truncated?"Partial snapshot: newest imported records only; comparisons may use an earlier record outside this snapshot.":"Complete observation snapshot.";
function inspect(r){selected=r.id;$("details").replaceChildren(el("h2","OBSERVATION #"+r.id),el("p",r.target),el("p",r.imported_at+" | HTTP "+String(r.status??"unknown")+" | "+r.severity,r.severity),el("small","Previous observation: "+(r.previous_id??"none")),el("h2","REGRESSION EVIDENCE"),el("pre",JSON.stringify(r.changes,null,2)),el("h2","CAPTURED REPORT"),el("pre",JSON.stringify(r.report,null,2)),el("h2","DIGESTS"),el("pre","Evidence: "+r.evidence_sha256+"\\nChain: "+r.chain_sha256));for(const tr of $("body").children)tr.classList.toggle("selected",Number(tr.dataset.id)===selected);}
function render(){const q=$("search").value.trim().toLowerCase(),t=$("target").value,s=$("severity").value;
const visible=rows.filter(r=>(!t||r.target===t)&&(!s||r.severity===s)&&(!q||[r.id,r.target,r.imported_at,r.status,r.severity,...r.changes.map(c=>c.id)].join(" ").toLowerCase().includes(q)));
$("count").textContent=visible.length+" matching observations";$("body").replaceChildren();$("history").replaceChildren();
for(const r of visible){const tr=el("tr","");tr.dataset.id=r.id;const b=el("button",r.target);b.type="button";b.addEventListener("click",()=>inspect(r));const c=el("td","");c.append(b);tr.append(el("td",r.id),c,el("td",r.status),el("td",r.severity,r.severity),el("td",r.imported_at));$("body").append(tr);}
for(const r of [...visible].reverse()){const b=el("button",r.id,r.severity);b.type="button";b.title=r.target+" | "+r.severity+" | "+r.imported_at;b.addEventListener("click",()=>inspect(r));$("history").append(b);}
const next=visible.find(r=>r.id===selected)||visible[0];if(next)inspect(next);else{selected=null;$("details").replaceChildren(el("p","No matching observations."));}}
for(const id of ["target","severity","search"])$(id).addEventListener(id==="search"?"input":"change",render);
$("reset").addEventListener("click",()=>{$("target").value="";$("severity").value="";$("search").value="";render();});render();'''


def digest(text):
    return base64.b64encode(hashlib.sha256(text.encode('utf-8')).digest()).decode('ascii')


def render(data):
    payload = evidence.canonical(data).decode('ascii')
    if len(payload) > MAX_PAYLOAD:
        raise ValueError('Dashboard payload exceeds 8 MB; reduce --limit')
    payload = payload.replace('&', r'\u0026').replace('<', r'\u003c').replace('>', r'\u003e')
    if len(payload) > MAX_PAYLOAD:
        raise ValueError('Escaped dashboard payload exceeds 8 MB; reduce --limit')
    policy = "default-src 'none'; script-src 'sha256-" + digest(SCRIPT) + "'; style-src 'sha256-" + digest(STYLE) + "'; base-uri 'none'; form-action 'none'"
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="'+html.escape(policy, quote=True)+'"><title>SIRR INTELLIGENCE TERMINAL</title><style>'+STYLE+'</style>'
            '<header><div><h1>SIRR // INTELLIGENCE TERMINAL</h1><small>v0.4.0 / LOCAL EVIDENCE SNAPSHOT</small></div><small>Exported UTC: <span id="stamp"></span></small></header>'
            '<main><div class="notice">Offline snapshot, not live monitoring. Import times are not verified capture times. Internal hash consistency is not proof of origin. Regression severity is heuristic. Reports may contain sensitive target-supplied text.</div>'
            '<div class="metrics"><div class="metric">Database records<strong id="records">—</strong></div><div class="metric">Database targets<strong id="targets">—</strong></div><div class="metric">Exported records<strong id="shown">—</strong></div><div class="metric">High-change records in export<strong id="high">—</strong></div></div>'
            '<p class="muted" id="scope"></p><div class="filters"><label>Target<select id="target"><option value="">All targets</option></select></label><label>Severity<select id="severity"><option value="">All severities</option><option>high</option><option>warning</option><option>info</option><option>unchanged</option><option>baseline</option></select></label><label>Search observations<input id="search" type="search" placeholder="URL, signal, status or ID"></label><button id="reset" type="button">Reset filters</button></div>'
            '<div class="panel"><h2>IMPORT TIMELINE / OLDEST TO NEWEST</h2><div id="history" class="history"></div><small>Each numbered control opens an observation. Colors indicate highest observed change severity.</small></div><div class="work"><section class="panel"><h2>OBSERVATION HISTORY</h2><p id="count" aria-live="polite"></p><div class="scroll"><table><thead><tr><th>ID</th><th>Target</th><th>HTTP</th><th>Severity</th><th>Imported UTC</th></tr></thead><tbody id="body"></tbody></table></div></section><section class="panel" id="details" aria-label="Evidence inspector"></section></div></main>'
            '<footer>Database chain head at export: <span id="checkpoint"></span><br>Local file / no external resources / no automatic refresh</footer><noscript>JavaScript is required for local filtering and inspection.</noscript>'
            '<script type="application/json" id="payload">'+payload+'</script><script>'+SCRIPT+'</script></html>')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('--db', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--limit', type=int, default=100)
    args = p.parse_args(argv)
    try:
        with intelligence.connect(args.db) as db:
            data = snapshot(db, args.limit)
        output = render(data)
        with args.output.open('x', encoding='utf-8') as file:
            file.write(output)
        print(f'Exported {len(data["rows"])} observations; open the local HTML file in a browser.')
        return 0
    except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError) as exc:
        print('Terminal failed: '+str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
