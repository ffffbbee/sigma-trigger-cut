import json,glob,collections
def load(f):
    t=open(f).read(); dec=json.JSONDecoder(); i=0; out=[]
    while True:
        while i<len(t) and t[i].isspace(): i+=1
        if i>=len(t): break
        o,j=dec.raw_decode(t,i); out.append(o); i=j
    return out
def flat(o):
    ev=o.get('Event',o) if isinstance(o,dict) else o
    r={}
    sysd=ev.get('System',{})
    for k,v in sysd.items():
        if isinstance(v,dict):
            a=v.get('#attributes',{})
            if k=='Provider' and 'Name' in a: r['Provider_Name']=a['Name']
            if k=='EventID' and '#text' in v: r['EventID']=v['#text']
        else: r[k]=v
    for sec in ('EventData','UserData'):
        ed=ev.get(sec)
        if isinstance(ed,dict):
            if sec=='UserData' and len(ed)==1 and isinstance(list(ed.values())[0],dict): ed=list(ed.values())[0]
            for k,v in ed.items():
                if k=='#attributes': continue
                r[k]=v if not isinstance(v,(dict,list)) else json.dumps(v)
    if 'Event' not in o: 
        for k,v in o.items():
            if not isinstance(v,(dict,list)): r.setdefault(k,v)
    return r
if __name__=='__main__':
    # The checkout was hard-coded as ../sig/ where this ran; it is an argument now.
    import sys
    SIG=(sys.argv[1] if len(sys.argv)>1 else '../sig').rstrip('/')+'/'
    c=collections.Counter(); n=0
    for f in glob.glob(SIG+'regression_data/rules/**/*.json',recursive=True):
        for o in load(f):
            n+=1; c[tuple(sorted(o.keys()))[:3]]+=1
    print(n,c.most_common(8))
