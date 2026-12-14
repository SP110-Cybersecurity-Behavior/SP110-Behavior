"""V3.4. Learn shared activity, local deviations and shortfalls in familiar work."""
from collections import Counter
from math import log,ceil
import engine as e

def rates(table,user,op):
    p={u:(stats['counts'].get(op,0)+1)/(stats['n']+2) for u,stats in table.items()}
    own=p.pop(user)
    return own,max(p.values())

def explain(model,row):
    """Only normalized operations, their positions and the profile identity enter the score."""
    table=model['table'];user=row['user'];ops=row['operations']
    profile=table[user];weights={}
    for op in sorted(set(ops)):
        own,peer=rates(table,user,op)
        # Learn the common background instead of listing safe commands.
        # The margin suppresses small frequency differences for common work.
        if own>=.25 or peer<.15:
            weights[op]=0.
        else:
            weights[op]=min(model['cap'],max(0.,log((peer+.025)/(own+.025))-.45))
    # Count familiar work only. Additional generic checks do not dilute this count.
    count=sum(op in profile['distinctive'] for op in ops)
    tail=(1+sum(n for i,n in enumerate(profile['histogram']) if i<=count))/(profile['n']+1)
    deficit=model['strength']*min(3.,-log(tail))
    best=-1.
    for start in range(max(1,len(ops)-model['span']+1)):
        end=min(len(ops),start+model['span'])
        hits=[dict(step=k+1,operation=ops[k],weight=weights[ops[k]])
              for k in range(start,end) if weights[ops[k]]>0]
        # Distinct executions can be informative even when the binary is the same.
        signals=sorted(hits,key=lambda h:(-h['weight'],h['step']))[:2]
        score=sum(h['weight'] for h in signals)
        if score>best:
            best=score;strongest=signals;window=[start+1,end]
    return dict(score=round(best+deficit,12),signals=strongest,window=window,
                local_score=best,deficit=deficit,familiar_steps=count)

def fit(training,calibration):
    # Share validation, count construction and provenance with the reference implementation.
    bundle=e.fit(training,calibration)
    model=bundle['model'];table=model['table']
    model.update(version='3.4',strength=.9,cap=1.4)
    for user,profile in table.items():
        own_ops=[]
        for op in sorted(profile['counts']):
            own,peer=rates(table,user,op)
            if own>=.25 and own>=2*peer:
                own_ops.append(op)
        values=Counter(sum(op in own_ops for op in r['operations']) for r in training if r['user']==user)
        profile.update(distinctive=own_ops,histogram=[values[i] for i in range(max(values)+1)])
    for user in table:
        scores=sorted(explain(model,r)['score'] for r in calibration if r['user']==user)
        limit=scores[ceil(.90*(len(scores)-1))]
        model['thresholds'][user]=limit
        bundle['training']['accounts'][user].update(threshold=limit,cal_flags=sum(v>limit for v in scores))
    bundle.update(schema='sp110.profile.34',model_hash=e.sha(e.encode(model)))
    return validate(bundle)

def validate(bundle):
    e.require(bundle['schema']=='sp110.profile.34' and bundle['model'].get('version')=='3.4','Expected a V3.4 profile')
    e.require(bundle['model']['cap']==1.4 and bundle['model']['strength']==.9,'Unexpected weights')
    e.validate_model(dict(bundle,schema='sp110.detail.1'))
    e.require(len(set(bundle['accounts'].values()))==len(bundle['accounts']),'Duplicate account mapping')
    for profile in bundle['model']['table'].values():
        h=profile['histogram']
        e.require(h and all(type(v)==int and v>=0 for v in h) and sum(h)==profile['n'],'Invalid activity distribution')
        e.require(set(profile['distinctive'])<=set(profile['counts']),'Unknown operation in reference')
    return bundle

def detect(bundle,rows):
    model=validate(bundle)['model']
    vocab=set().union(*(p['counts'] for p in model['table'].values()))
    results=[]
    for r in sorted(e.check_rows(rows),key=lambda x:(e.stamp(x['started_utc']),x['id'])):
        x={k:r[k] for k in ('id','user','session','started_utc','programs','operations','file_events')}
        x.update(label=None,scenario=None,window=[],signals=[],verdict='Unscored',score=None,threshold=None)
        if bundle['accounts'].get(r['user'])!=r['uid']:
            x['reason']='Account and UID do not match a trained profile.'
        elif not set(r['operations']).intersection(vocab):
            x['reason']='No observed operations in the reference profiles.'
        else:
            d=explain(model,r)
            limit=model['thresholds'][r['user']]
            x.update(**d,threshold=limit,verdict='Alert' if d['score']>limit else 'Normal')
            x['reason']=('Above threshold. ' if d['score']>limit else 'At or below threshold. ')+(
                'Local evidence %.3f, familiar activity shortfall %.3f. Observed %d characteristic steps.'
                %(d['local_score'],d['deficit'],d['familiar_steps']))
            if set(r['operations'])-vocab:x['reason']+=' Some operations lack training coverage.'
        results.append(x)
    return results
