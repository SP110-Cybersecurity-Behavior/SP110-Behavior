"""SP-110. Portable, session-based V3.3 detail training and scoring."""
from collections import Counter,defaultdict
from datetime import datetime,timezone
from pathlib import Path
import csv,hashlib,json,math,os,re,tempfile
import detail33

def require(ok,message):
    if not ok:raise ValueError(message)

def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')
def encode(data):
    return (json.dumps(data,sort_keys=True,ensure_ascii=False,allow_nan=False,indent=2)+'\n').encode()
def sha(data):
    return hashlib.sha256(data).hexdigest()
def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def save(path,obj):
    with Path(path).open('xb') as fp:fp.write(encode(obj))
def stamp(iso):
    dt=datetime.fromisoformat(iso.replace('Z','+00:00'))
    require(dt.tzinfo is not None,'Time zone required')
    return dt.astimezone(timezone.utc)
def table(path,rows,keys):
    with path.open('x',encoding='utf-8',newline='') as fp:
        out=csv.DictWriter(fp,fieldnames=keys,extrasaction='ignore');out.writeheader()
        for row in rows:out.writerow(row)

def normalize(raw):
    """Discard all literal arguments after computing structural operation categories."""
    p=raw['programs']
    return dict(id=str(raw['id']),user=raw['user'],uid=int(raw['uid']),session=int(raw['session']),
                boot=raw['boot'],started_utc=raw['started_utc'],file_events=int(raw['file_events']),
                programs=p,operations=detail33.encode(p,raw['argv']))

def check_rows(rows):
    ids=set();sessions=set()
    for x in rows:
        p=x['programs'];ops=x['operations']
        require(re.fullmatch('[A-Za-z0-9_.-]{1,96}',x['id']) and re.fullmatch('[a-z_][a-z0-9_-]{0,31}',x['user']),'Invalid identifier')
        require(x['id'] not in ids and (x['boot'],x['session']) not in sessions,'Duplicate session')
        ids.add(x['id']);sessions.add((x['boot'],x['session']))
        require(isinstance(x['uid'],int) and x['uid']>=1000 and 0<=x['session']<2**32-1 and x['file_events']>=0,'Bad identity or event count')
        stamp(x['started_utc'])
        require(len(p)==len(ops) and len(p)>0 and all(re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,63}',a) for a in p),'Invalid program sequence')
        require(all(re.fullmatch('[a-z0-9_.,]{1,80}',a) for a in ops),'Invalid operation sequence')
        require(all(o=='other' or o.split('.')[0]==n for n,o in zip(p,ops)),'Operation mismatch')
        require(not set(x).intersection(('argv','commands','seed','kind','label','marker','width','scenario','activity')),'Unnormalized input')
    return rows

def fit(training,calibration):
    """Accept reviewed normal samples only. Calibration is strictly later."""
    check_rows(training+calibration)
    require(training and calibration and max(stamp(x['started_utc']) for x in training)<min(stamp(x['started_utc']) for x in calibration),'Overlapping training and calibration')
    users={x['user'] for x in training}
    require(len(users)>=2 and users=={x['user'] for x in calibration},'Need separate normal calibration for each of at least two accounts')
    ids={}
    for x in training+calibration:
        require(ids.setdefault(x['user'],x['uid'])==x['uid'],'Account identity changed')
    require(len(set(ids.values()))==len(ids),'UID collision')
    model=dict(span=6,table={},thresholds={})
    for user in sorted(users):
        counts=Counter();n=0
        for x in training:
            if x['user']==user:
                counts.update(sorted(set(x['operations'])));n+=1
        require(n>0,'Missing reference')
        model['table'][user]=dict(n=n,counts=dict(counts))
    stats=dict(train_n=len(training),cal_n=len(calibration),accounts={})
    for user in sorted(users):
        values=sorted(explain(model,x)['score'] for x in calibration if x['user']==user)
        cutoff=values[math.ceil(.90*(len(values)-1))]
        model['thresholds'][user]=cutoff
        stats['accounts'][user]=dict(train_n=model['table'][user]['n'],cal_n=len(values),threshold=cutoff,
                                     cal_flags=sum(v>cutoff for v in values))
    return dict(schema='sp110.detail.1',model=model,training=stats,accounts=ids,
                model_hash=sha(encode(model)),cutoff_utc=max(x['started_utc'] for x in calibration),
                development_sha256=sha(encode([training,calibration])))

def validate_model(bundle):
    m=bundle['model']
    require(bundle['schema']=='sp110.detail.1' and sha(encode(m))==bundle['model_hash'],'Model digest mismatch')
    require(m['span']==6 and len(m['table'])>=2 and set(m['table'])==set(m['thresholds'])==set(bundle['accounts'])==set(bundle['training']['accounts']),'Bad model schema')
    for u,account in m['table'].items():
        n=account['n'];cut=m['thresholds'][u]
        require(n>0 and all(type(v)==int and 0<v<=n for v in account['counts'].values()),'Invalid profile')
        require(math.isfinite(cut) and cut>=0 and cut==bundle['training']['accounts'][u]['threshold'],'Bad cutoff')
    return bundle

def explain(model,row):
    """Match the V3.3 detail formula exactly, including maxima and tie behavior."""
    user=row['user'];p=row['programs'];ops=row['operations']
    table=model['table'];weight={}
    for op in sorted(set(ops)):
        freq={u:(t['counts'].get(op,0)+1)/(t['n']+2) for u,t in table.items()}
        own=freq.pop(user);peer=max(freq.values())
        weight[op]=max(0.,math.log(peer/own))*math.sqrt(peer/(peer+.10))*(1-own)
    best=-1.;span=model['span']
    for start in range(max(1,len(ops)-span+1)):
        end=min(start+span,len(ops));votes={}
        for i in range(start,end):
            op=ops[i];w=weight[op]
            if w>0 and (p[i] not in votes or w>votes[p[i]]['weight']):
                votes[p[i]]=dict(step=i+1,operation=op,weight=w)
        pair=sorted(votes.values(),key=lambda x:(-x['weight'],x['step']))[:2]
        value=sum(v['weight']*(.5 if i else 1.) for i,v in enumerate(pair))
        if value>best:best=value;window=[start+1,end];signals=pair
    return dict(score=best,window=window,signals=signals)

def detect(bundle,rows):
    model=validate_model(bundle)['model']
    vocab=set().union(*(set(a['counts']) for a in model['table'].values()))
    results=[]
    for x in sorted(check_rows(rows),key=lambda r:(stamp(r['started_utc']),r['id'])):
        u=x['user']
        public={k:x[k] for k in ['id','user','session','started_utc','programs','operations','file_events']}
        public.update(label=None,scenario=None,window=[],signals=[],verdict='Unscored',score=None,threshold=None)
        if bundle['accounts'].get(u)!=x['uid']:
            public['reason']='No matching account and UID in this profile.'
        elif not set(x['operations']).intersection(vocab):
            public['reason']='No operation in this session has training coverage.'
        else:
            d=explain(model,x);limit=model['thresholds'][u]
            alert=d['score']>limit
            public.update(**d,threshold=limit,verdict='Alert' if alert else 'Normal')
            strongest=', '.join(a['operation'] for a in d['signals'])
            text='Above the account threshold.' if alert else 'At or below the account threshold.'
            if strongest:text+=' Strongest local evidence from '+strongest+'.'
            if set(x['operations'])-vocab:text+=' Some operations have no reference evidence.'
            public['reason']=text
        results.append(public)
    return results

def evaluate(rows,labels):
    """Labels are attached after every score and decision is final."""
    if labels is None:return None
    require(set(labels)=={x['id'] for x in rows},'Label keys do not match observations')
    counts=Counter()
    for x in rows:
        a=labels[x['id']]
        require(a['label'] in ('normal','controlled_anomaly') and a['scenario'] in ('partial','full','transfer'),'Unexpected label')
        x.update(label=a['label'],scenario=a['scenario'])
        if x['verdict']=='Unscored':continue
        flag=x['verdict']=='Alert'
        counts[('t' if flag==(a['label']=='controlled_anomaly') else 'f')+('p' if flag else 'n')]+=1
    tp,fp,tn,fn=[counts[k] for k in ('tp','fp','tn','fn')]
    ratio=lambda a,b:a/b if b else None
    return dict(n=tp+fp+tn+fn,tp=tp,fp=fp,tn=tn,fn=fn,recall=ratio(tp,tp+fn),precision=ratio(tp,tp+fp),
                fpr=ratio(fp,fp+tn),f1=ratio(2*tp,2*tp+fp+fn),
                balanced_accuracy=(tp/(tp+fn)+tn/(tn+fp))/2 if (tp+fn)*(tn+fp) else None)

def report(bundle,rows,quality,mode,history=None,labels=None):
    import stability
    require(quality['sessions']==len(rows) and quality['commands']==sum(len(x['programs']) for x in rows)
            and quality['files']==sum(x['file_events'] for x in rows),'Inconsistent event totals')
    sessions=detect(bundle,rows)
    metrics=evaluate(sessions,labels)
    comparison=stability.analyze(history,bundle['model']) if history is not None else None
    return dict(version='V3.3 detail',mode=mode,generated_utc=now(),quality=quality,training=bundle['training'],
                sessions=sessions,metrics=metrics,stability=comparison,model_hash=bundle['model_hash'])

def publish(out,result,bundle):
    """Build all outputs in a new private directory. Existing runs are immutable."""
    import dashboard
    out=Path(out)
    require(not out.exists(),'Output already exists. Choose a fresh destination.')
    html=dashboard.render(result)
    out.parent.mkdir(parents=True,exist_ok=True)
    temp=Path(tempfile.mkdtemp(prefix='.sp110-',dir=out.parent))
    save(temp/'report.json',result);save(temp/'model.json',bundle)
    rows=result['sessions']
    table(temp/'decisions.csv',rows,['id','user','session','started_utc','file_events','score','threshold','verdict','reason','scenario','label'])
    table(temp/'operations.csv',(dict(id=x['id'],step=i,program=p,operation=o) for x in rows
        for i,(p,o) in enumerate(zip(x['programs'],x['operations']),1)),['id','step','program','operation'])
    with (temp/'index.html').open('x',encoding='utf8',newline='\n') as f:f.write(html)
    save(temp/'manifest.json',{p.name:sha(p.read_bytes()) for p in sorted(temp.iterdir())})
    require(not out.exists(),'Destination appeared while writing.')
    temp.rename(out)
    print('Output',out/'index.html')
    print('Session results',dict(Counter(r['verdict'] for r in rows)),'rejected',result['quality']['rejected'])
    if result['metrics'] is not None:print('Evaluation',result['metrics'])
    if result['stability'] is not None:print('Fixed model daily alerts',[(a['date'],a['flags'],a['n']) for a in result['stability']['days']])
