"""Paired acceptance report. All decisions are produced before joining labels."""
from collections import Counter
import engine as e
import model34

COLUMNS='model batch id user session group label wc score threshold alert'.split()

def compare(models,rows,labels):
    e.check_rows(rows)
    predictions=[]
    outputs={m:(model34 if m=='v34' else e).detect(models[m],rows) for m in ('frozen','refit','v34')}
    e.require(set(labels)=={r['id'] for r in rows},'Unequal observations and labels')
    for name,decisions in outputs.items():
        for r in decisions:
            e.require(r['verdict'] in ('Alert','Normal'),'Unscored holdout')
            truth=labels[r['id']]
            e.require(truth['batch'] in ('test','later') and truth['label'] in ('normal','controlled_anomaly'),'Unrecognized holdout truth')
            predictions.append(dict(model=name,batch=truth['batch'],id=r['id'],user=r['user'],session=r['session'],
                     group=truth['group'],label=truth['label'],wc=int('wc.bytes' in r['operations']),
                     score=r['score'],threshold=r['threshold'],alert=int(r['verdict']=='Alert')))
    return predictions,outputs['v34']

def metrics(rows):
    normals=[r for r in rows if r['label']=='normal']
    changed=[r for r in rows if r['label']=='controlled_anomaly']
    byte=[r for r in normals if r['wc']]
    e.require(normals and byte and len(changed)==len(normals),'Expected paired data including byte checks')
    fp=sum(r['alert'] for r in normals);tp=sum(r['alert'] for r in changed)
    bad=sum(r['alert'] for r in byte);tn=len(normals)-fp;fn=len(changed)-tp
    return dict(n=len(rows),tp=tp,fp=fp,tn=tn,fn=fn,wc_fp=bad,wc_n=len(byte),wc_fpr=bad/len(byte),
                fpr=fp/len(normals),fnr=fn/len(changed),balanced_accuracy=(tp/len(changed)+tn/len(normals))/2)

def checks(rows,c):
    out=[]
    def gate(name,ok,explanation):
        out.append(dict(name=name,passed=bool(ok),detail=explanation))
    old,ref,now=[metrics([x for x in rows if x['model']==m]) for m in ('frozen','refit','v34')]
    for key,label,rule in [('wc_fpr','False alerts on normal byte checks','wc_max'),
                           ('fpr','All normal false alerts','fpr_max'),('fnr','Two-step miss rate','fnr_max')]:
        limit=c[rule]
        gate(label,now[key]<=limit,f"{now[key]:.2%} · limit {limit:.0%}")
    for k,label in [('wc_fpr','Byte-check false alerts'),('fnr','Two-step misses')]:
        gate(label+' vs. frozen V3.3',now[k]<old[k],f"{now[k]:.2%} · frozen {old[k]:.2%} · must improve")
    gate('Balanced accuracy vs. retrained V3.3',now['balanced_accuracy']>=ref['balanced_accuracy'],
         f"{now['balanced_accuracy']:.2%} · must meet or exceed {ref['balanced_accuracy']:.2%}")
    v=[x for x in rows if x['model']=='v34']
    a,b=[metrics([x for x in v if x['batch']==name]) for name in ('test','later')]
    for key,label in [('fpr','False alert rate'),('fnr','Miss rate')]:
        gap=abs(a[key]-b[key]);limit=c['max_'+key+'_drift']
        gate(label+' change across batches',gap<=limit+1e-12,f"{100*gap:.2f} pp · limit {limit*100:.0f} pp")
        value,who=max((metrics([x for x in v if x['user']==u])[key],u) for u in sorted(set(r['user'] for r in v)))
        limit=c['per_user_'+key+'_max']
        gate(label+' by account',value<=limit,f"Highest {value:.2%} ({who}) · limit {limit:.0%}")
    return out

def benchmark(models,rows,quality,labels,criteria,mode):
    pred,decisions=compare(models,rows,labels)
    y={k:dict(label=v['label'],scenario='partial') for k,v in labels.items()}
    m=e.evaluate(decisions,y)
    for r in decisions:r['scenario']='two steps / '+labels[r['id']]['batch']
    details=basic_report(models['v34'],decisions,quality,mode,m)
    summary=dict(rows=pred,checks=checks(pred,criteria),train_n=details['training']['train_n'],
                cal_n=details['training']['cal_n'],start_utc=decisions[0]['started_utc'],end_utc=decisions[-1]['started_utc'])
    return details,summary

def basic_report(bundle,decisions,q,mode,metrics=None):
    e.require(len(decisions)==q['sessions'] and q['commands']==sum(len(r['programs']) for r in decisions)
              and q['files']==sum(r['file_events'] for r in decisions),'Wrong activity totals')
    return dict(version='V3.4',mode=mode,generated_utc=e.now(),quality=q,training=bundle['training'],sessions=decisions,
                metrics=metrics,stability=None,model_hash=bundle['model_hash'])
