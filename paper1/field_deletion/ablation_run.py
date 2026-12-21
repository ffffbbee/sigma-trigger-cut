import sys,glob,yaml,re,sqlite3,itertools,json,collections,argparse
import pandas as pd
# The module arrived as ablation_events.py; it was imported as `ev` where the script ran.
from ablation_events import load,flat
from sigma.collection import SigmaCollection
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaDetection, SigmaDetectionItem
# The two inputs were hard-coded where the script ran (a SigmaHQ checkout at ../sig/ and an
# uploaded copy of the per-rule results); they are arguments now, and nothing else changed.
# SIG is used as a string prefix of the rule paths, so it keeps its trailing slash.
ap=argparse.ArgumentParser()
ap.add_argument('--sigma',required=True,help='SigmaHQ checkout at da9bb07d')
ap.add_argument('--results',default='revision/t1_results_augmented.csv')
args=ap.parse_args()
SIG=args.sigma.rstrip('/')+'/'
res=pd.read_csv(args.results).set_index('path')
B=sqliteBackend()
def fields_of(rule):
    fs=set()
    def walk(x):
        if isinstance(x,SigmaDetection):
            for y in x.detection_items: walk(y)
        elif isinstance(x,SigmaDetectionItem):
            if x.field: fs.add(x.field)
    for d in rule.detection.detections.values(): walk(d)
    return fs
def evaluate(sql,ev):
    cols=dict(ev)
    for _ in range(60):
        con=sqlite3.connect(':memory:')
        con.create_function('REGEXP',2,lambda p,v: v is not None and re.search(p,str(v)) is not None)
        names=list(cols)
        con.execute('CREATE TABLE logs (%s)'%','.join('"%s" TEXT COLLATE NOCASE'%n for n in names) if names else 'CREATE TABLE logs (dummy)')
        if names: con.execute('INSERT INTO logs VALUES (%s)'%','.join('?'*len(names)),[None if v is None else str(v) for v in cols.values()])
        try: return len(con.execute(sql).fetchall())>0
        except sqlite3.OperationalError as e:
            m=re.search(r'no such column: (.+)',str(e))
            if not m: raise
            cols[m.group(1).strip('"')]=None
    raise RuntimeError('cols')
rows=[]
for rp in sorted(glob.glob(SIG+'rules*/**/*.yml',recursive=True)):
    txt=open(rp).read()
    if 'regression_tests_path' not in txt: continue
    rel=rp[len(SIG):]
    y=yaml.safe_load(txt)
    if 'regression_tests_path' not in y: continue
    js=glob.glob(SIG+'regression_data/**/%s.json'%y['id'],recursive=True)
    rec=dict(path=rel,id=y['id'])
    try:
        rule=SigmaCollection.from_yaml(txt); sql=B.convert(rule)[0]
    except Exception as e:
        rec['status']='convert_error: '+str(e)[:80]; rows.append(rec); continue
    if not js: rec['status']='no_json'; rows.append(rec); continue
    evs=[flat(o) for o in load(js[0])]
    allf=fields_of(rule.rules[0])
    r=res.loc[rel] if rel in res.index else None
    pos=set(str(r.possible_fields).split('|')) if r is not None and isinstance(r.possible_fields,str) else set()
    nec=set(str(r.necessary_fields).split('|')) if r is not None and isinstance(r.necessary_fields,str) else set()
    rec.update(cut=r.cut_f if r is not None else None, min_s=r.min_s if r is not None else None, nec=sorted(nec), pos=sorted(pos), neg_only=sorted(allf-pos))
    try: fired=[e for e in evs if evaluate(sql,e)]
    except Exception as e:
        rec['status']='eval_error: '+str(e)[:80]; rows.append(rec); continue
    rec['n_events']=len(evs); rec['n_fired']=len(fired)
    if not fired: rec['status']='baseline_no_match'; rows.append(rec); continue
    rec['status']='ok'
    ev=fired[0]
    present=[f for f in sorted(allf) if f in ev]
    rec['present']=present
    single={}
    for f in present:
        e2={k:v for k,v in ev.items() if k!=f}; single[f]=evaluate(sql,e2)
    rec['single']=single
    # event-level min drop among positive fields present
    pp=[f for f in present if f in pos]; emin=None
    for k in range(1,len(pp)+1):
        for comb in itertools.combinations(pp,k):
            e2={a:b for a,b in ev.items() if a not in comb}
            if not evaluate(sql,e2): emin=k; break
        if emin: break
    rec['event_min_drop']=emin
    rows.append(rec)
json.dump(rows,open('ablation.json','w'),indent=1,default=str)
df=pd.DataFrame(rows); print(df.status.value_counts())
