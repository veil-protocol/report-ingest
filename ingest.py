#!/usr/bin/env python3
"""
report-ingest — SOURCE-AGNOSTIC report-body -> OpenCTI ingestion engine.

Generalization of the proven ORKL overnight body-miner. Works across ANY body of
reports: an xtm2 report feed (by createdBy), a folder of local files, or a URL list.
Pipeline (all config-driven; read-only until `seat --commit`):

  enumerate <cfg>        -> runs/<name>/queue.json      [{report_id, fetch_ref, method, name}]
  fetch     <cfg> <i>    -> runs/<name>/bodies/<i>.json [{report_id,name,body}]
  resolve   <cfg> <i>    -> runs/<name>/proposals/<i>.json  (EXISTS/NEW/CONFLICT vs xtm2 alias index)
  alias-index <cfg>      -> runs/<name>/alias_index.json (build/refresh the resolve index)
  consolidate <cfg>      -> runs/<name>/MERGE-LEDGER.json + LEDGER.md  (cross-batch dedup)
  seat      <cfg> [--commit] -> write to xtm2 (create NEW, enrich EXISTS, seat edges), labeled cfg.label

The agent-facing EXTRACT step (body -> {entities,relationships}) is driven by the
workflow (report-ingest/ingest_workflow.js) which writes runs/<name>/extracts/<i>.json.
Everything except the source adapter is source-independent.
"""
import sys, os, json, re, ssl, time, urllib.request, glob, collections, signal

HERE = os.path.dirname(os.path.abspath(__file__))
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE

# ---------- config / run-dir ----------
def load_cfg(path):
    if not os.path.isabs(path) and not os.path.exists(path):
        path = os.path.join(HERE, 'configs', path if path.endswith('.json') else path + '.json')
    cfg = json.load(open(path))
    # expand ${ENV_VAR} placeholders (keeps secrets out of committed configs)
    def _expand(v):
        if isinstance(v, str):
            m = re.fullmatch(r'\$\{(\w+)\}', v.strip())
            return os.environ.get(m.group(1), '') if m else v
        if isinstance(v, dict): return {k: _expand(x) for k, x in v.items()}
        if isinstance(v, list): return [_expand(x) for x in v]
        return v
    cfg = _expand(cfg)
    cfg.setdefault('batch_size', 20)
    cfg.setdefault('body_max_chars', 16000)
    cfg.setdefault('label_color', '#8e24aa')
    cfg['_run'] = os.path.join(HERE, 'runs', cfg['name'])
    for sub in ('bodies', 'extracts', 'proposals', 'qa'):
        os.makedirs(os.path.join(cfg['_run'], sub), exist_ok=True)
    return cfg

def RUN(cfg, *p): return os.path.join(cfg['_run'], *p)

def gql(cfg, q, variables=None):
    body = {'query': q}
    if variables is not None: body['variables'] = variables
    for _ in range(5):
        try:
            r = urllib.request.Request(cfg['xtm2_url'].rstrip('/') + '/graphql',
                data=json.dumps(body).encode(),
                headers={'Authorization': 'Bearer ' + cfg['xtm2_token'], 'Content-Type': 'application/json'})
            return json.load(urllib.request.urlopen(r, timeout=120, context=CTX))
        except Exception:
            time.sleep(2)
    return {}

def norm(s): return re.sub(r'[^a-z0-9]', '', (s or '').lower())

# ---------- SOURCE ADAPTERS (enumerate + fetch) ----------
import sources  # noqa: E402

def cmd_enumerate(cfg):
    q = sources.enumerate_source(cfg, gql)           # [{report_id, fetch_ref, method, name}]
    append = '--append' in sys.argv
    write = '--write' in sys.argv or append
    B = cfg['batch_size']
    existing = []
    if append and os.path.exists(RUN(cfg, 'queue.json')):
        existing = json.load(open(RUN(cfg, 'queue.json')))
        have = {r['report_id'] for r in existing}
        q = [r for r in q if r['report_id'] not in have]
        start = (len(existing) + B - 1) // B
        pad = start * B - len(existing)
        merged = existing + [{'report_id': '__pad__%d' % i, 'fetch_ref': '', 'method': 'pad', 'name': 'pad'} for i in range(pad)] + q
        print('append mode: existing=%d net-new=%d new-batches %d..%d' % (len(existing), len(q), start, (len(merged)+B-1)//B-1))
    else:
        merged = q
    if write:
        json.dump(merged, open(RUN(cfg, 'queue.json'), 'w'))
    print('queue %s: %d reports | %d batches (B=%d) | %s' % (
        cfg['name'], len(merged), (len(merged)+B-1)//B, B, 'WROTE' if write else 'DRY-RUN (--write/--append)'))

def cmd_fetch(cfg, i):
    B = cfg['batch_size']
    q = json.load(open(RUN(cfg, 'queue.json')))[i*B:(i+1)*B]
    out = []
    for r in q:
        if r.get('method') == 'pad':
            continue
        try:
            body = sources.fetch_body(cfg, r)[: cfg['body_max_chars']]
            out.append({'report_id': r['report_id'], 'name': r['name'], 'body': body})
        except Exception as e:
            out.append({'report_id': r['report_id'], 'name': r['name'], 'body': '', 'error': str(e)[:80]})
    json.dump(out, open(RUN(cfg, 'bodies', '%d.json' % i), 'w'))
    print('fetched batch %d: %d/%d bodies' % (i, sum(1 for x in out if x['body']), len(out)))

# ---------- alias index (resolve support) ----------
COMPAT = {'Intrusion-Set': {'Intrusion-Set', 'Threat-Actor-Group'}, 'Threat-Actor-Group': {'Threat-Actor-Group', 'Intrusion-Set'},
          'Threat-Actor-Individual': {'Threat-Actor-Individual'}, 'Campaign': {'Campaign'}, 'Malware': {'Malware'},
          'Tool': {'Tool'}, 'Attack-Pattern': {'Attack-Pattern'}, 'Vulnerability': {'Vulnerability'}}
SKIP = {'Identity-Sector', 'Location'}

def cmd_alias_index(cfg):
    """Build {norm(name/alias): [[entity_type, main_name, id], ...]} across resolvable xtm2 domain objects."""
    idx = {}
    Q = ('{ stixDomainObjects(first:1000%s,types:["Intrusion-Set","Threat-Actor-Group","Threat-Actor-Individual",'
         '"Campaign","Malware","Tool","Attack-Pattern","Vulnerability"]){pageInfo{endCursor hasNextPage} '
         'edges{node{id entity_type representative{main} ... on StixDomainObject{x_opencti_aliases:objectLabel{id}}}}} }')
    # aliases vary by type; pull generic name + aliases via a simpler per-type pass
    TYPES = ['Intrusion-Set', 'Threat-Actor-Group', 'Threat-Actor-Individual', 'Campaign', 'Malware', 'Tool', 'Attack-Pattern', 'Vulnerability']
    n = 0
    for t in TYPES:
        after = None
        while True:
            q = ('{ stixDomainObjects(first:500%s,types:["%s"]){pageInfo{endCursor hasNextPage} '
                 'edges{node{id entity_type representative{main} '
                 '... on IntrusionSet{aliases} ... on ThreatActorGroup{aliases} ... on ThreatActorIndividual{aliases} '
                 '... on Campaign{aliases} ... on Malware{aliases} ... on Tool{aliases} ... on AttackPattern{x_mitre_id}}}} }'
                 ) % ((',after:"%s"' % after if after else ''), t)
            d = gql(cfg, q).get('data', {}).get('stixDomainObjects')
            if not d: break
            for e in d['edges']:
                nd = e['node']; main = (nd.get('representative') or {}).get('main') or ''
                keys = [main] + list(nd.get('aliases') or [])
                if nd.get('x_mitre_id'): keys.append(nd['x_mitre_id'])
                for k in keys:
                    idx.setdefault(norm(k), []).append([nd['entity_type'], main, nd['id']])
                n += 1
            if not d['pageInfo']['hasNextPage']: break
            after = d['pageInfo']['endCursor']
    json.dump(idx, open(RUN(cfg, 'alias_index.json'), 'w'))
    print('alias index: %d objects, %d keys -> %s' % (n, len(idx), RUN(cfg, 'alias_index.json')))

def cmd_resolve(cfg, i):
    idx = json.load(open(RUN(cfg, 'alias_index.json')))
    ex = json.load(open(RUN(cfg, 'extracts', '%d.json' % i)))
    items = []
    for rpt in ex:
        emap = {}
        for e in rpt.get('entities', []):
            t = e.get('type'); nm = e.get('name') or ''
            if t in SKIP:
                e['_disp'] = 'SKIP'; e['_rid'] = None; emap[e.get('tmp_id')] = e; continue
            cands = []
            for key in [nm] + list(e.get('aliases') or []): cands += idx.get(norm(key), [])
            comp = [c for c in cands if c[0] in COMPAT.get(t, set())]
            if comp: e['_disp'] = 'EXISTS'; e['_rid'] = comp[0][2]; e['_rname'] = comp[0][1]
            elif cands: e['_disp'] = 'CONFLICT'; e['_rid'] = None; e['_conf_type'] = cands[0][0]; e['_conf_name'] = cands[0][1]
            else: e['_disp'] = 'NEW'; e['_rid'] = None
            emap[e.get('tmp_id')] = e
        for r in rpt.get('relationships', []):
            s = emap.get(r.get('source')); t = emap.get(r.get('target'))
            r['_s_disp'] = (s or {}).get('_disp'); r['_t_disp'] = (t or {}).get('_disp')
            r['_s_rid'] = (s or {}).get('_rid'); r['_t_rid'] = (t or {}).get('_rid')
            r['_s_name'] = (s or {}).get('name'); r['_t_name'] = (t or {}).get('name')
        items.append(rpt)
    json.dump({'batch': i, 'items': items}, open(RUN(cfg, 'proposals', '%d.json' % i), 'w'))
    ne = sum(len(it.get('entities', [])) for it in items); nr = sum(len(it.get('relationships', [])) for it in items)
    print('resolved batch %d: %d entities, %d edges' % (i, ne, nr))

# ---------- consolidate ----------
def ckey(e):
    if e.get('_disp') == 'EXISTS': return 'EXISTS::' + str(e.get('_rid'))
    if e.get('_disp') == 'CONFLICT': return 'CONFLICT::' + e['type'] + '::' + norm(e.get('name'))
    if e.get('_disp') == 'SKIP': return 'HIER::' + e['type'] + '::' + norm(e.get('name'))
    return 'NEW::' + e['type'] + '::' + norm(e.get('name'))

def cmd_consolidate(cfg):
    canon = {}; edges = collections.Counter(); edgemeta = {}; nrpt = 0
    for f in glob.glob(RUN(cfg, 'proposals', '*.json')):
        for it in json.load(open(f)).get('items', []):
            nrpt += 1; rid = it.get('report_id'); km = {}
            for e in it.get('entities', []):
                k = ckey(e); km[e.get('tmp_id')] = k
                r = canon.setdefault(k, {'type': e['type'], 'name': e.get('name'), 'disp': e.get('_disp'), 'rid': e.get('_rid'),
                    'rname': e.get('_rname'), 'conf': (e.get('_conf_type'), e.get('_conf_name')), 'aliases': set(),
                    'desc': '', 'fields': {}, 'mitre': e.get('mitre_id'), 'reports': set(), 'evidence': []})
                r['reports'].add(rid)
                for a in (e.get('aliases') or []): r['aliases'].add(a)
                if len(e.get('description') or '') > len(r['desc']): r['desc'] = e['description']
                for fk, fv in (e.get('fields') or {}).items():
                    if isinstance(fv, list): r['fields'].setdefault(fk, set()).update(fv)
                    else: r['fields'].setdefault(fk, fv)
                if e.get('evidence'): r['evidence'].append([rid, e['evidence'][:120]])
            for rel in it.get('relationships', []):
                s = km.get(rel.get('source')); t = km.get(rel.get('target'))
                if not (s and t): continue
                key = (s, rel['predicate'], t); edges[key] += 1
                m = edgemeta.setdefault(key, {'s_disp': rel.get('_s_disp'), 't_disp': rel.get('_t_disp'),
                    's_rid': rel.get('_s_rid'), 't_rid': rel.get('_t_rid'), 'conf': []})
                if rel.get('confidence') is not None: m['conf'].append(rel['confidence'])
    by = collections.Counter(e['disp'] for e in canon.values())
    seatable = [k for k, cc in edges.items() if cc >= 2 and edgemeta[k]['s_disp'] == 'EXISTS' and edgemeta[k]['t_disp'] == 'EXISTS']
    out = {'reports_processed': nrpt, 'unique_entities': len(canon), 'dispositions': dict(by),
        'entities': [{**v, 'ckey': k, 'aliases': sorted(v['aliases']), 'reports': sorted(v['reports']), 'support': len(v['reports']),
            'fields': {fk: (sorted(fv) if isinstance(fv, set) else fv) for fk, fv in v['fields'].items()}} for k, v in canon.items()],
        'edges': [{'s': k[0], 'p': k[1], 't': k[2], 'support': edges[k], **edgemeta[k]} for k in edges],
        'auto_seatable_edges': len(seatable)}
    json.dump(out, open(RUN(cfg, 'MERGE-LEDGER.json'), 'w'), default=str)
    md = ['# %s Merge Ledger\n' % cfg['name'],
          'Reports processed: **%d** · unique entities: **%d** · unique edges: **%d**\n' % (nrpt, len(canon), len(edges)),
          '| Disposition | Count |', '|---|---|']
    for d in ('EXISTS', 'NEW', 'CONFLICT', 'SKIP'): md.append('| %s | %d |' % (d, by.get(d, 0)))
    md.append('\n**Auto-seatable edges** (both endpoints existing, ≥2 reports): %d' % len(seatable))
    newc = collections.Counter(v['type'] for v in canon.values() if v['disp'] == 'NEW')
    md.append('\n## NET-NEW by type (await review)\n| Type | Count |\n|---|---|')
    for t, cc in newc.most_common(): md.append('| %s | %d |' % (t, cc))
    md.append('\n## CONFLICTS (await review)\n| Proposed | Entity | Graph has |\n|---|---|---|')
    for v in canon.values():
        if v['disp'] == 'CONFLICT': md.append('| %s | %s | %s |' % (v['type'], v['name'], v['conf'][0]))
    open(RUN(cfg, 'LEDGER.md'), 'w').write('\n'.join(md))
    print('ledger %s: reports=%d entities=%d edges=%d dispositions=%s auto-seatable-edges=%d' % (
        cfg['name'], nrpt, len(canon), len(edges), dict(by), len(seatable)))

# ---------- seat (the only writing command) ----------
class _TO(Exception): pass
def _alarm(s, f): raise _TO()

def cmd_seat(cfg):
    from pycti import OpenCTIApiClient
    COMMIT = '--commit' in sys.argv
    c = OpenCTIApiClient(cfg['xtm2_url'], cfg['xtm2_token'], ssl_verify=False, log_level='error')
    signal.signal(signal.SIGALRM, _alarm)
    def T(fn, secs=12):
        signal.alarm(secs)
        try: return fn()
        except _TO: return '__timeout__'
        finally: signal.alarm(0)
    L = json.load(open(RUN(cfg, 'MERGE-LEDGER.json')))
    log = {'created': collections.Counter(), 'enriched': 0, 'edges': 0, 'skipped_edges': 0, 'errors': []}
    LBL = c.label.create(value=cfg['label'], color=cfg['label_color'])['id'] if COMMIT else None
    def LB(): return [LBL] if LBL else []
    SEEN = {}; SEEN_IDS = set(); EDGE_SEEN = set()
    def _paginate(q_fmt, root, use):
        after = None
        while True:
            d = gql(cfg, q_fmt % (',after:"%s"' % after if after else '', cfg['_label_id']))['data'][root]
            for e in d['edges']: use(e['node'])
            if not d['pageInfo']['hasNextPage']: break
            after = d['pageInfo']['endCursor']
    if COMMIT:
        cfg['_label_id'] = LBL
        def _ent(n):
            SEEN_IDS.add(n['id']); nm = (n.get('representative') or {}).get('main')
            if nm: SEEN[(n['entity_type'], norm(nm))] = n['id']
        _paginate('{ stixCoreObjects(first:1000%s,filters:{mode:and,filters:[{key:"objectLabel",values:["%s"]}],filterGroups:[]}){pageInfo{endCursor hasNextPage} edges{node{id entity_type representative{main}}}} }', 'stixCoreObjects', _ent)
        print('resume index: %d objects already seated' % len(SEEN_IDS))
        def _edge(n):
            fr = (n.get('from') or {}).get('id'); to = (n.get('to') or {}).get('id')
            if fr and to: EDGE_SEEN.add((fr, n.get('relationship_type'), to))
        _paginate('{ stixCoreRelationships(first:1000%s,filters:{mode:and,filters:[{key:"objectLabel",values:["%s"]}],filterGroups:[]}){pageInfo{endCursor hasNextPage} edges{node{relationship_type from{... on BasicObject{id}} to{... on BasicObject{id}}}}} }', 'stixCoreRelationships', _edge)
        print('edge index: %d edges already seated' % len(EDGE_SEEN))
    CREATE = {
        'Intrusion-Set': lambda e: c.intrusion_set.create(name=e['name'], aliases=e['aliases'], description=e['desc'][:1500], update=False, confidence=80, objectLabel=LB()),
        'Threat-Actor-Group': lambda e: c.threat_actor_group.create(name=e['name'], aliases=e['aliases'], description=e['desc'][:1500], update=False, confidence=80, objectLabel=LB()),
        'Threat-Actor-Individual': lambda e: c.threat_actor_individual.create(name=e['name'], aliases=e['aliases'], description=e['desc'][:1500], update=False, confidence=80, objectLabel=LB()),
        'Campaign': lambda e: c.campaign.create(name=e['name'], aliases=e['aliases'], description=e['desc'][:1500], update=False, confidence=80, objectLabel=LB()),
        'Malware': lambda e: c.malware.create(name=e['name'], aliases=e['aliases'], description=e['desc'][:1500], is_family=bool((e.get('fields') or {}).get('is_family', True)), malware_types=(e.get('fields') or {}).get('malware_types') or None, update=False, confidence=80, objectLabel=LB()),
        'Tool': lambda e: c.tool.create(name=e['name'], aliases=e['aliases'], description=e['desc'][:1500], tool_types=(e.get('fields') or {}).get('tool_types') or None, update=False, confidence=80, objectLabel=LB()),
        'Attack-Pattern': lambda e: c.attack_pattern.create(name=e['name'], description=e['desc'][:1500], x_mitre_id=e.get('mitre'), update=False, confidence=80, objectLabel=LB()),
        'Vulnerability': lambda e: c.vulnerability.create(name=e['name'], description=e['desc'][:1500], update=False, confidence=80, objectLabel=LB()),
        'Identity-Organization': lambda e: c.identity.create(type='Organization', name=e['name'], description=e['desc'][:800], update=False, objectLabel=LB()),
        'Infrastructure': lambda e: c.infrastructure.create(name=e['name'], description=e['desc'][:1500], aliases=e['aliases'], infrastructure_types=(e.get('fields') or {}).get('infrastructure_types') or None, update=False, confidence=80, objectLabel=LB()),
    }
    STIXT = {'Intrusion-Set': 'Intrusion-Set', 'Threat-Actor-Group': 'Threat-Actor-Group', 'Threat-Actor-Individual': 'Threat-Actor-Individual', 'Campaign': 'Campaign', 'Malware': 'Malware', 'Tool': 'Tool', 'Attack-Pattern': 'Attack-Pattern', 'Vulnerability': 'Vulnerability', 'Identity-Organization': 'Identity', 'Infrastructure': 'Infrastructure'}
    def find_id(name, t):
        hit = SEEN.get((STIXT.get(t, t), norm(name)))
        if hit: return hit
        try:
            for o in (c.stix_domain_object.list(search=name, types=[STIXT.get(t, t)], first=8) or []):
                if (o.get('name') or '').strip().lower() == (name or '').strip().lower(): return o.get('id')
        except Exception: pass
        return None
    def resolve_hier(e):
        try:
            if e['type'] == 'Identity-Sector':
                r = c.identity.read(filters={'mode': 'and', 'filters': [{'key': 'name', 'values': [e['name']]}], 'filterGroups': []})
            else:
                r = c.location.read(filters={'mode': 'and', 'filters': [{'key': 'name', 'values': [e['name']]}], 'filterGroups': []})
            return r['id'] if r else None
        except Exception: return None
    idmap = {}
    for _n, e in enumerate(L['entities']):
        if _n % 2000 == 0: print('entities %d/%d created=%d enriched=%d errors=%d' % (_n, len(L['entities']), sum(log['created'].values()), log['enriched'], len(log['errors'])), flush=True)
        ck = e['ckey']; disp = e['disp']
        try:
            if disp == 'EXISTS':
                idmap[ck] = e['rid']
                if COMMIT and e['rid'] and e['rid'] not in SEEN_IDS:
                    if e['aliases']: T(lambda e=e: c.stix_domain_object.update_field(id=e['rid'], input=[{'key': 'aliases', 'value': e['aliases'], 'operation': 'add'}]))
                    T(lambda e=e: c.stix_domain_object.update_field(id=e['rid'], input=[{'key': 'objectLabel', 'value': [LBL], 'operation': 'add'}]))
                    SEEN_IDS.add(e['rid'])
                log['enriched'] += 1
            elif disp in ('NEW', 'CONFLICT') and e['type'] in CREATE:
                if COMMIT:
                    pre = SEEN.get((STIXT.get(e['type'], e['type']), norm(e['name'])))
                    if pre: idmap[ck] = pre
                    else:
                        obj = T(lambda e=e: CREATE[e['type']](e))
                        if isinstance(obj, dict) and obj.get('id'):
                            idmap[ck] = obj['id']; SEEN[(STIXT.get(e['type'], e['type']), norm(e['name']))] = obj['id']
                log['created'][e['type']] += 1
            elif disp == 'SKIP':
                idmap[ck] = resolve_hier(e) if COMMIT else '__hier__'
        except Exception as ex:
            if 'duplicate' in str(ex).lower():
                fid = find_id(e.get('name'), e['type'])
                if fid: idmap[ck] = fid
            else:
                log['errors'].append('%s %s: %s' % (e['type'], e.get('name'), str(ex)[:120]))
    etype = {e['ckey']: e['type'] for e in L['entities']}
    OPER = {'Intrusion-Set', 'Threat-Actor-Group', 'Threat-Actor-Individual', 'Campaign'}
    def norm_pred(st, p, tt):
        if tt == 'Vulnerability':
            if p in ('uses', 'drops', 'downloads'): return 'exploits' if st in ('Malware', 'Tool') else 'targets'
            if p == 'exploits' and st in OPER: return 'targets'
            if p not in ('exploits', 'targets', 'has'): return 'targets'
        return p
    print('ENTITY PHASE DONE: created=%d enriched=%d errors=%d -> seating %d edges' % (sum(log['created'].values()), log['enriched'], len(log['errors']), len(L['edges'])), flush=True)
    for _m, ed in enumerate(L['edges']):
        if _m % 2000 == 0: print('edges %d/%d seated=%d skipped=%d' % (_m, len(L['edges']), log['edges'], log['skipped_edges']), flush=True)
        s = idmap.get(ed['s']); t = idmap.get(ed['t'])
        if not (s and t) or s == '__hier__' or t == '__hier__':
            log['skipped_edges'] += 1; continue
        p = norm_pred(etype.get(ed['s']), ed['p'], etype.get(ed['t']))
        if COMMIT and (s, p, t) in EDGE_SEEN:
            log['edges'] += 1; continue
        if COMMIT:
            def _mk(s=s, t=t, p=p):
                try:
                    c.stix_core_relationship.create(fromId=s, toId=t, relationship_type=p, confidence=80, objectLabel=LB()); return 'ok'
                except Exception as ex:
                    return 'dup' if 'duplicate' in str(ex).lower() else 'skip'
            r = T(_mk)
            if r in ('ok', 'dup'): log['edges'] += 1
            else: log['skipped_edges'] += 1
        else: log['edges'] += 1
    print(('COMMITTED' if COMMIT else 'DRY-RUN') + ': create=%s total_new=%d enriched_existing=%d edges=%d skipped_edges=%d errors=%d' % (
        dict(log['created']), sum(log['created'].values()), log['enriched'], log['edges'], log['skipped_edges'], len(log['errors'])))
    if log['errors']: print('first errors:', log['errors'][:5])
    json.dump({k: (dict(v) if isinstance(v, collections.Counter) else v) for k, v in log.items()}, open(RUN(cfg, 'seat-log.json'), 'w'), indent=1)

if __name__ == '__main__':
    cmd = sys.argv[1]; cfg = load_cfg(sys.argv[2])
    if cmd == 'enumerate': cmd_enumerate(cfg)
    elif cmd == 'alias-index': cmd_alias_index(cfg)
    elif cmd == 'fetch': cmd_fetch(cfg, int(sys.argv[3]))
    elif cmd == 'resolve': cmd_resolve(cfg, int(sys.argv[3]))
    elif cmd == 'consolidate': cmd_consolidate(cfg)
    elif cmd == 'seat': cmd_seat(cfg)
    else: print('unknown command', cmd)
