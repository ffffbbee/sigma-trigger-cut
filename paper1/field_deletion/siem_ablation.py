"""
siem_ablation.py - field-ablation check of Sigma rules in OpenSearch (Winlogbeat-style documents).

For every SigmaHQ rule that ships a regression-test event, the script
  1. indexes the original event and copies with one rule field removed
     (and, for rules with cut|F| >= 2, with every set of up to cut|F| positive fields removed)
     into a SEPARATE index (default: sigma-ablation); existing indices are not touched;
  2. converts the rule with pySigma (OpenSearch Lucene backend) and runs it on these documents;
  3. records which variants fire and compares them with the structural prediction.

No rule is modified and no event is altered except by deleting fields.

Usage
  set OS_PASSWORD=...            (Windows)   /  export OS_PASSWORD=...   (Linux/macOS)
  python siem_ablation.py --sigma <SigmaHQ checkout at da9bb07d> --results t1_results_augmented.csv
  python siem_ablation.py ... --offline     (no OpenSearch: evaluates the same Lucene queries locally)
  python siem_ablation.py ... --engine elastic   (local Docker: ES_URL defaults to http://localhost:9200; Elastic Cloud: set ES_URL and ES_API_KEY)
Environment: OS_HOST (localhost), OS_PORT (9200), OS_USER (admin), OS_PASSWORD, OS_INDEX (sigma-ablation)
Output: siem_ablation_results.csv
"""
import argparse, glob, itertools, json, os, re, sys, fnmatch
import pandas as pd, yaml
from sigma.collection import SigmaCollection
from sigma.rule import SigmaDetection, SigmaDetectionItem
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.processing.pipeline import ProcessingPipeline, ProcessingItem
from sigma.processing.transformations import FieldMappingTransformation, AddFieldnamePrefixTransformation
from sigma.processing.conditions import ExcludeFieldCondition

SYS = {'EventID': 'winlog.event_id', 'Channel': 'winlog.channel',
       'Provider_Name': 'winlog.provider_name', 'Computer': 'winlog.computer_name'}

# ---------------------------------------------------------------- events
def load_json_events(path):
    t = open(path, encoding='utf-8').read(); dec = json.JSONDecoder(); i = 0; out = []
    while True:
        while i < len(t) and t[i].isspace(): i += 1
        if i >= len(t): break
        o, i = dec.raw_decode(t, i); out.append(o)
    return out

def flat(o):
    ev = o.get('Event', o); r = {}
    for k, v in ev.get('System', {}).items():
        if isinstance(v, dict):
            a = v.get('#attributes', {})
            if k == 'Provider' and 'Name' in a: r['Provider_Name'] = a['Name']
            if k == 'EventID' and '#text' in v: r['EventID'] = v['#text']
        else: r[k] = v
    for sec in ('EventData', 'UserData'):
        ed = ev.get(sec)
        if isinstance(ed, dict):
            if sec == 'UserData' and len(ed) == 1 and isinstance(list(ed.values())[0], dict):
                ed = list(ed.values())[0]
            for k, v in ed.items():
                if k == '#attributes': continue
                r[k] = v if not isinstance(v, (dict, list)) else json.dumps(v)
    return r

def to_doc(flat_ev, rule_id, variant):
    """Winlogbeat-like layout. Keys and string values are lower-cased (see fold())."""
    w = {'event_data': {}}
    for k, v in flat_ev.items():
        val = None if v is None else str(v).lower()
        if k in SYS: w[SYS[k].split('.', 1)[1]] = val
        else: w['event_data'][k.lower()] = val
    return {'winlog': w, 'abl': {'rule_id': rule_id, 'variant': variant}}

# ---------------------------------------------------------------- rules
def backend():
    p = ProcessingPipeline(name='winlogbeat-raw', priority=20, items=[
        ProcessingItem(identifier='sys', transformation=FieldMappingTransformation(SYS)),
        ProcessingItem(identifier='prefix', transformation=AddFieldnamePrefixTransformation('winlog.event_data.'),
                       field_name_conditions=[ExcludeFieldCondition(fields=list(SYS.values()))])])
    return OpensearchLuceneBackend(processing_pipeline=p)

def rule_fields(rule):
    fs = set()
    def walk(x):
        if isinstance(x, SigmaDetection):
            for y in x.detection_items: walk(y)
        elif isinstance(x, SigmaDetectionItem) and x.field: fs.add(x.field)
    for d in rule.detection.detections.values(): walk(d)
    return fs

RE_SEG = re.compile(r':/((?:\\.|[^/\\])*)/')
def fold(q):
    """Sigma matching is case-insensitive; keyword fields in OpenSearch are not.
    Lower-case field names and values (documents are lower-cased the same way),
    keep the operators AND/OR/NOT, and in regex segments keep escaped characters (\\S, \\D ...).
    Regex segments are also wrapped in .*( ).* because Lucene anchors regexp queries.
    Side effect: case-sensitive |re patterns become case-insensitive (reported, few rules)."""
    out = []; last = 0
    for m in RE_SEG.finditer(q):
        out.append(q[last:m.start()].lower())
        body = re.sub(r'^\(\?[imsx]+\)', '', m.group(1))   # inline flags: unsupported by Lucene, moot after folding
        body = re.sub(r'(\\.)|([A-Z])', lambda x: x.group(1) or x.group(2).lower(), body)
        out.append(':/.*(' + body + ').*/')   # Sigma |re is a search; Lucene regexp must match the whole term
        last = m.end()
    out.append(q[last:].lower()); s = ''.join(out)
    s = re.sub(r'(?<!\\)(\s)(and|or)(?=\s)', lambda m: m.group(1) + m.group(2).upper(), s)
    s = re.sub(r'(^|(?<!\\)\s|\()not(?=\s)', lambda m: m.group(1) + 'NOT', s)
    return s

def build_cases(sigma_dir, results_csv):
    res = pd.read_csv(results_csv).set_index('path'); cases = []; skipped = []
    for rp in sorted(glob.glob(os.path.join(sigma_dir, 'rules*', '**', '*.yml'), recursive=True)):
        txt = open(rp, encoding='utf-8').read()
        if 'regression_tests_path' not in txt: continue
        rel = os.path.relpath(rp, sigma_dir).replace('\\', '/')
        y = yaml.safe_load(txt)
        js = glob.glob(os.path.join(sigma_dir, 'regression_data', '**', y['id'] + '.json'), recursive=True)
        if not js: skipped.append((rel, 'no_json')); continue
        try:
            allf = rule_fields(SigmaCollection.from_yaml(txt).rules[0])   # before the pipeline renames fields
            q = fold(backend().convert(SigmaCollection.from_yaml(txt))[0])
        except Exception as e:
            skipped.append((rel, 'convert: ' + type(e).__name__)); continue
        r = res.loc[rel] if rel in res.index else None
        split = lambda s: set(s.split('|')) if isinstance(s, str) else set()
        pos = split(r.possible_fields) if r is not None else set()
        nec = split(r.necessary_fields) if r is not None else set()
        cut = int(r.cut_f) if r is not None and pd.notna(r.cut_f) else None
        cases.append(dict(path=rel, rule_id=y['id'], query=q, events=[flat(o) for o in load_json_events(js[0])],
                          fields=allf, pos=pos, nec=nec, cut=cut,
                          min_s=(r.min_s if r is not None else None)))
    return cases, skipped

def variants(case, ev):
    present = sorted(f for f in case['fields'] if f in ev)
    yield 'orig', (), {k: v for k, v in ev.items()}
    for f in present:
        yield 'drop:' + f, (f,), {k: v for k, v in ev.items() if k != f}
    if case['cut'] and case['cut'] >= 2:
        pp = [f for f in present if f in case['pos']]
        for k in range(2, min(case['cut'], len(pp)) + 1):
            for comb in itertools.combinations(pp, k):
                yield 'drop:' + '+'.join(comb), comb, {a: b for a, b in ev.items() if a not in comb}

# ---------------------------------------------------------------- offline evaluator (for validation only)
def _get(doc, field):
    node = doc
    for part in field.split('.'):
        if not isinstance(node, dict) or part not in node: return None
        node = node[part]
    return node

def _unesc(s): return re.sub(r'\\(.)', r'\1', s)

def _match_word(val, w):
    if val is None: return False
    if re.search(r'(?<!\\)[*?]', w):
        pat = ''.join('.*' if t == '*' else '.' if t == '?' else re.escape(_unesc(t))
                      for t in re.findall(r'\\.|\*|\?|[^*?\\]+', w))
        return re.fullmatch(pat, val, re.S) is not None
    return val == _unesc(w)

def offline_eval(node, doc, field=None):
    from luqum import tree as T
    if isinstance(node, (T.Group, T.FieldGroup)): return offline_eval(node.expr, doc, field)
    if isinstance(node, T.AndOperation): return all(offline_eval(c, doc, field) for c in node.children)
    if isinstance(node, (T.OrOperation, T.UnknownOperation)): return any(offline_eval(c, doc, field) for c in node.children)
    if isinstance(node, (T.Not, T.Prohibit)): return not offline_eval(node.a, doc, field)
    if isinstance(node, T.SearchField):
        if node.name == '_exists_': return _get(doc, str(node.expr)) is not None
        return offline_eval(node.expr, doc, node.name)
    v = _get(doc, field) if field else None
    if isinstance(node, T.Word): return _match_word(v, node.value)
    if isinstance(node, T.Phrase): return v is not None and v == _unesc(node.value[1:-1])
    if isinstance(node, T.Regex):
        try: return v is not None and re.fullmatch(node.value[1:-1], v, re.S) is not None
        except re.error: return False
    raise NotImplementedError(type(node).__name__)

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sigma', required=True); ap.add_argument('--results', required=True)
    ap.add_argument('--out', default='siem_ablation_results.csv'); ap.add_argument('--offline', action='store_true')
    ap.add_argument('--keep-index', action='store_true')
    ap.add_argument('--engine', choices=['opensearch', 'elastic'], default='opensearch')
    a = ap.parse_args()
    cases, skipped = build_cases(a.sigma, a.results)
    print(f'{len(cases)} rules converted, {len(skipped)} skipped')
    docs = []
    for c in cases:
        for ev_i, ev in enumerate(c['events']):
            for name, dropped, e2 in variants(c, ev):
                d = to_doc(e2, c['rule_id'], f'{ev_i}|{name}'); docs.append((c, ev_i, name, dropped, d))
    fired = set()
    if a.offline:
        from luqum.parser import parser
        trees = {c['rule_id']: parser.parse(c['query']) for c in cases}
        for c, ev_i, name, dropped, d in docs:
            if offline_eval(trees[c['rule_id']], d): fired.add((c['rule_id'], d['abl']['variant']))
    else:
        idx = os.environ.get('OS_INDEX', 'sigma-ablation')
        if a.engine == 'elastic':      # Elasticsearch: ES_URL (default http://localhost:9200); ES_API_KEY optional
            from elasticsearch import Elasticsearch, helpers
            url = os.environ.get('ES_URL', 'http://localhost:9200'); key = os.environ.get('ES_API_KEY')
            cl = Elasticsearch(url, api_key=key, request_timeout=120) if key else Elasticsearch(url, request_timeout=120)
        else:                          # local OpenSearch
            from opensearchpy import OpenSearch, helpers
            cl = OpenSearch(hosts=[{'host': os.environ.get('OS_HOST', 'localhost'), 'port': int(os.environ.get('OS_PORT', 9200))}],
                            http_auth=(os.environ.get('OS_USER', 'admin'), os.environ['OS_PASSWORD']),
                            use_ssl=True, verify_certs=False, ssl_show_warn=False)
        print('engine:', a.engine, cl.info()['version']['number'])
        if cl.indices.exists(index=idx): sys.exit(f'Index {idx} already exists; choose another OS_INDEX or delete it yourself.')
        cl.indices.create(index=idx, body={'mappings': {'dynamic_templates': [
            {'strings': {'match_mapping_type': 'string', 'mapping': {'type': 'keyword', 'ignore_above': 32766}}}]}})
        helpers.bulk(cl, ({'_index': idx, '_source': d} for *_, d in docs), refresh=True)
        for c in cases:
            body = {'size': 10000, '_source': ['abl'], 'query': {'bool': {
                'filter': [{'term': {'abl.rule_id': c['rule_id']}}],
                'must': [{'query_string': {'query': c['query'], 'allow_leading_wildcard': True}}]}}}
            for h in cl.search(index=idx, body=body)['hits']['hits']:
                fired.add((c['rule_id'], h['_source']['abl']['variant']))
        if not a.keep_index: cl.indices.delete(index=idx)
    rows = []
    for c, ev_i, name, dropped, d in docs:
        base = (c['rule_id'], f'{ev_i}|orig') in fired
        role = ('none' if not dropped else
                'necessary' if len(dropped) == 1 and dropped[0] in c['nec'] else
                'positive' if all(f in c['pos'] for f in dropped) else
                'filter_only' if not any(f in c['pos'] for f in dropped) else 'mixed')
        pred = None
        if base and dropped:
            if role == 'necessary': pred = False          # Proposition 1: necessary field removed -> silent
            elif role == 'filter_only': pred = True       # positive support untouched
        rows.append(dict(path=c['path'], rule_id=c['rule_id'], event=ev_i, variant=name, n_dropped=len(dropped),
                         field_role=role, cut_f=c['cut'], min_s=c['min_s'], baseline_fires=base,
                         fires=(c['rule_id'], d['abl']['variant']) in fired, predicted_fires=pred))
    df = pd.DataFrame(rows); df.to_csv(a.out, index=False)
    for p, why in skipped: print('skipped:', p, why)
    b = df[df.variant == 'orig']; print(f'baseline: {b.baseline_fires.sum()} of {len(b)} events fire')
    t = df[df.predicted_fires.notna()]
    print('prediction agreement:', (t.fires == t.predicted_fires).sum(), 'of', len(t))
    print(t[t.fires != t.predicted_fires][['path', 'variant', 'field_role', 'fires']].to_string())

if __name__ == '__main__':
    main()
