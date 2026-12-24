#!/usr/bin/env python3
"""Bake run params into a workflow script as consts (Workflow `args` do not propagate here).
Usage: embed_launch.py <workflow.js> <out.js> <params.json>
params.json: {cfg, hint, idx:[...], doSeat:bool, maxAttempts:int}  (cfg/hint optional)
If 'hint' omitted but 'cfg' given, the hint is read from configs/<cfg>.json extract_hint."""
import sys, json, os, re
HERE = os.path.dirname(os.path.abspath(__file__))
wf, out, pj = sys.argv[1], sys.argv[2], sys.argv[3]
P = json.load(open(pj))
if 'hint' not in P and P.get('cfg'):
    cfp = os.path.join(HERE, 'configs', P['cfg'] + '.json')
    if os.path.exists(cfp): P['hint'] = json.load(open(cfp)).get('extract_hint', '')
P.setdefault('hint', ''); P.setdefault('maxAttempts', 4); P.setdefault('doSeat', False)
src = open(wf).read()
# inject embed object right after the meta block (after first "}\n")
inject = 'const __EMBED = ' + json.dumps({'cfg': P.get('cfg'), 'hint': P['hint'], 'idx': P['idx'],
    'doSeat': bool(P['doSeat']), 'maxAttempts': P['maxAttempts']}) + ';\n'
src = re.sub(r'(\n\}\n)', lambda m: m.group(1) + inject, src, count=1)
# rewrite arg-reading expressions -> embedded consts (patterns for both workflows; absent ones ignored)
REPL = [
    (r"\(args && args\.config\) \|\| 'orkl-allyears'", "__EMBED.cfg"),
    (r"\(args && args\.extractHint\) \|\| ''", "__EMBED.hint"),
    (r"\(args && args\.maxAttempts\) \|\| 4", "(__EMBED.maxAttempts||4)"),
    (r"\(args && args\.batches\) \? args\.batches : 826", "826"),
    (r"!!\(args && args\.seat === true\)", "__EMBED.doSeat"),
    (r"!\(args && args\.seat === false\)", "__EMBED.doSeat"),
    # multi-line IDX blocks:
    (r"\(args && Array\.isArray\(args\.only\)\) \? args\.only\s*\n\s*: \(args && typeof args\.batches === 'number'\) \? Array\.from\(\{ length: args\.batches \}, \(_, i\) => i\)\s*\n\s*: \[\]", "__EMBED.idx"),
    (r"\(args && Array\.isArray\(args\.only\)\) \? args\.only : Array\.from\(\{ length: BATCHES \}, \(_, i\) => i\)", "__EMBED.idx"),
]
for pat, rep in REPL:
    src = re.sub(pat, lambda m, rep=rep: rep, src)
open(out, 'w').write(src)
print('embedded -> %s | cfg=%s idx=%d batches doSeat=%s hintlen=%d' % (out, P.get('cfg'), len(P['idx']), P['doSeat'], len(P['hint'])))
