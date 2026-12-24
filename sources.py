#!/usr/bin/env python3
"""
Pluggable SOURCE ADAPTERS for report-ingest.

A source adapter answers two questions for the engine:
  enumerate_source(cfg, gql) -> [{report_id, fetch_ref, method, name}]
  fetch_body(cfg, item)      -> str (the report text)

Add a new corpus by adding a cfg['source']['type'] branch here. The rest of the
engine (resolve/consolidate/seat) is fully source-independent.

Supported source types
-----------------------
xtm2_reports : reports already in OpenCTI, selected by createdBy (+ optional published window).
               body_method: 'archive_txt' (ORKL-style .txt mirror) | 'external_url' (first fetchable
               externalReference URL) | 'report_content' (the report's own description/content field).
local_files  : a directory of report files (txt/md/html/json). report_id = sha1(path).
url_list     : a JSON/CSV list of {name,url} to WebFetch/urllib.
"""
import os, re, ssl, json, glob, hashlib, urllib.request

CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
UA = {'User-Agent': 'Mozilla/5.0 (report-ingest; defensive-cti research)'}

def _get(url, timeout=40):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout, context=CTX).read().decode('utf-8', 'ignore')

def _strip_html(h):
    h = re.sub(r'(?is)<(script|style)[^>]*>.*?</\1>', ' ', h)
    h = re.sub(r'(?s)<[^>]+>', ' ', h)
    return re.sub(r'\s+', ' ', h).strip()

# ---------------- enumerate ----------------
def enumerate_source(cfg, gql):
    s = cfg['source']; typ = s['type']
    if typ == 'xtm2_reports':
        return _enum_xtm2(cfg, gql)
    if typ == 'local_files':
        out = []
        for p in sorted(glob.glob(os.path.join(s['dir'], s.get('glob', '*')))):
            if not os.path.isfile(p): continue
            rid = hashlib.sha1(p.encode()).hexdigest()
            out.append({'report_id': rid, 'fetch_ref': p, 'method': 'local_file', 'name': os.path.basename(p)[:80]})
        return out
    if typ == 'deepdarkcti_md':
        # split each markdown link-table into row-chunks; each chunk = one "report body"
        rpc = s.get('rows_per_chunk', 50); out = []
        for p in sorted(glob.glob(os.path.join(s['dir'], '*.md'))):
            base = os.path.basename(p)
            if base.lower() in ('readme.md', 'methods.md'): continue
            lines = open(p, errors='ignore').read().splitlines()
            hdr = [l for l in lines[:4] if l.strip().startswith('|')][:2]  # table header + separator
            rows = [l for l in lines if l.strip().startswith('|')]
            data = rows[2:] if len(rows) > 2 else []
            for ci in range(0, len(data), rpc):
                chunk = data[ci:ci+rpc]
                rid = hashlib.sha1(('%s#%d' % (p, ci)).encode()).hexdigest()
                out.append({'report_id': rid, 'fetch_ref': '%s#%d:%d' % (p, ci, ci+rpc), 'method': 'md_chunk',
                            'name': '%s rows %d-%d' % (base, ci, ci+len(chunk)), '_hdr': '\n'.join(hdr)})
        return out
    if typ == 'url_list':
        rows = json.load(open(s['urls_file'])) if s['urls_file'].endswith('.json') else \
            [{'name': l.split(',')[0], 'url': l.split(',')[1].strip()} for l in open(s['urls_file']) if ',' in l]
        return [{'report_id': hashlib.sha1(r['url'].encode()).hexdigest(), 'fetch_ref': r['url'],
                 'method': s.get('body_method', 'url'), 'name': (r.get('name') or r['url'])[:80]} for r in rows]
    raise ValueError('unknown source type: ' + typ)

def _enum_xtm2(cfg, gql):
    s = cfg['source']; bm = s.get('body_method', 'archive_txt')
    filters = [{'key': 'createdBy', 'values': [s['created_by']]}]
    if s.get('published_after'):
        filters.append({'key': 'published', 'values': [s['published_after']], 'operator': 'gt'})
    fj = json.dumps({'mode': 'and', 'filters': filters, 'filterGroups': []})
    Q = ('{ reports(first:500%s,filters:' + fj.replace('"', '\\"') +
         '){pageInfo{endCursor hasNextPage} edges{node{id name published description content '
         'externalReferences{edges{node{url}}}}}} }')
    # NB: inline-filter escaping is finicky; use variables instead for safety
    Qv = ('query($after:ID,$f:FilterGroup){ reports(first:500,after:$after,filters:$f){'
          'pageInfo{endCursor hasNextPage} edges{node{id name published description content '
          'externalReferences{edges{node{url}}}}}} }')
    fg = {'mode': 'and', 'filters': filters, 'filterGroups': []}
    after = None; out = []
    while True:
        d = gql(cfg, Qv, {'after': after, 'f': fg}).get('data', {}).get('reports')
        if not d: break
        for e in d['edges']:
            nd = e['node']
            ref, method = None, None
            if bm == 'archive_txt':
                for r in nd['externalReferences']['edges']:
                    u = r['node'].get('url') or ''
                    if s.get('url_match', 'archive.orkl.eu') in u and u.endswith(s.get('url_suffix', '.txt')):
                        ref, method = u, 'archive_txt'; break
            elif bm == 'external_url':
                for r in nd['externalReferences']['edges']:
                    u = r['node'].get('url') or ''
                    if u and 'otx.alienvault' not in u and 'virustotal' not in u:
                        ref, method = u, 'external_url'; break
            elif bm == 'report_content':
                txt = (nd.get('content') or nd.get('description') or '')
                if len(txt) >= s.get('min_content_chars', 400):
                    ref, method = nd['id'], 'report_content'
            if ref:
                out.append({'report_id': nd['id'], 'fetch_ref': ref, 'method': method, 'name': (nd.get('name') or '')[:80]})
        if not d['pageInfo']['hasNextPage']: break
        after = d['pageInfo']['endCursor']
    return out

# ---------------- fetch ----------------
def fetch_body(cfg, item):
    m = item.get('method'); ref = item.get('fetch_ref')
    if m == 'archive_txt':
        return _get(ref)
    if m == 'local_file':
        raw = open(ref, 'r', errors='ignore').read()
        return _strip_html(raw) if ref.lower().endswith(('.html', '.htm')) else raw
    if m == 'md_chunk':
        path, span = ref.rsplit('#', 1); a, b = (int(x) for x in span.split(':'))
        lines = open(path, errors='ignore').read().splitlines()
        rows = [l for l in lines if l.strip().startswith('|')]
        data = rows[2:] if len(rows) > 2 else []
        hdr = item.get('_hdr') or ('\n'.join(rows[:2]) if len(rows) >= 2 else '')
        return 'FILE: %s\n%s\n%s' % (os.path.basename(path), hdr, '\n'.join(data[a:b]))
    if m in ('external_url', 'url'):
        return _strip_html(_get(ref))
    if m == 'report_content':
        # pull the report's own content/description back out of xtm2
        from ingest import gql as _g  # engine's gql
        Qv = 'query($id:String!){ report(id:$id){ content description } }'
        d = _g(cfg, Qv, {'id': ref}).get('data', {}).get('report') or {}
        return d.get('content') or d.get('description') or ''
    raise ValueError('unknown fetch method: ' + str(m))
