"""SP-110 V3.4. Offline evaluation and detection for completed lab SSH sessions."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,json,sys,os,tempfile,contextlib,io
import engine as e
import model34 as v
import evaluate34 as ev
import ingest,acceptance
HERE=Path(__file__).resolve().parent

def packet(rows,quality):
    return dict(schema='sp110.capture.1',rows=e.check_rows([e.normalize(x) for x in rows]),quality=quality)

def collect(auth,audit,accounts,scope):
    return packet(*ingest.collect_logs(auth,audit,accounts,scope['sessions'],scope['ports'],scope['start_utc'],scope['end_utc']))

def lab(folder,split):
    receipts=list(ingest.json_rows(folder/'raw/sessions.jsonl'))
    e.require(all(r['split']==split and (split=='test' or r['kind']=='normal') for r in receipts),'Unexpected split or label')
    raw,q=ingest.read_lab(folder/'raw',folder/'execve.jsonl')
    e.require(len(raw)==len(receipts) and not q['rejected'],'Check incomplete lab evidence')
    print(folder.name,q)
    return [e.normalize(x) for x in raw],q

def demo(sample,base=None):
    data={}
    for phase,split in [('train','train'),('cal','calibration'),('test','test'),('later','test')]:
        if base:
            data[phase],q=lab(base/phase,split)
            e.require(q==sample['quality'][phase],'Activity totals differ')
            expected=sample[phase]
            for source,alias in zip(data[phase],expected,strict=True):
                reduced=dict(source,boot='lab-'+e.sha(source['boot'].encode())[:12])
                e.require(reduced==alias,'Unexpected evidence')
        else:data[phase]=sample[phase]
    allrows=e.check_rows(sum(data.values(),[]))
    e.require(all(e.stamp(x['started_utc'])<=e.stamp(y['started_utc']) for x,y in zip(allrows,allrows[1:])),'Overlapping batches')
    for left,right in [('train','cal'),('cal','test'),('test','later')]:
        e.require(e.stamp(data[left][-1]['started_utc'])<e.stamp(data[right][0]['started_utc']),'Check batch order')
    train,cal=data['train'],data['cal']
    models=dict(frozen=e.validate_model(sample['frozen']),refit=e.fit(train,cal),v34=v.fit(train,cal))
    e.require({k:m['model_hash'] for k,m in models.items()}==sample['expected'],'Reference parameters differ')
    rows=data['test']+data['later']
    totals={k:sum(sample['quality'][b][k] for b in ('test','later')) for k in ('sessions','commands','files','auth','rejected')}
    result,summary=ev.benchmark(models,rows,dict(totals,issues=[]),sample['labels'],sample['criteria'],
                                  'VM validation' if base else 'Offline replay')
    return models['v34'],result,summary

def publish(dest,bundle,result,summary=None):
    e.require(not dest.exists(),'Use a fresh output path.')
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.working-',dir=dest.parent) as tmp:
        out=Path(tmp)/'report'
        with contextlib.redirect_stdout(io.StringIO()):
            e.publish(out,result,bundle)
        print('Matched evidence',result['quality'])
        if result['metrics']:print('Labeled evaluation',result['metrics'])
        if summary is not None:
            e.save(out/'summary.json',summary)
            e.table(out/'predictions.csv',summary['rows'],ev.COLUMNS)
            page=acceptance.render(summary)
            study=e.load(HERE/'diagnostics.json')
            e.save(out/'diagnostics.json',study)
            obs=study['byte_check']['observed']
            extra=f"""<section class="card" id="byte-study" style="margin-top:16px"><h2>Does the byte check itself cause alerts?</h2>
            <p>In {int(obs['v34']['groups'])} additional pairs of normal VM sessions, only the option changed from <code>wc -l</code> to <code>wc -c</code>.
            The frozen model raised {int(obs['frozen']['to_alert'])} new alerts. The retrained model raised {int(obs['refit']['to_alert'])}.
            V3.4 raised {int(obs['v34']['to_alert'])} and its scores stayed identical. Both versions of {int(obs['v34']['byte_fp'])} pairs were flagged by V3.4.</p>
            <p class="note">Separate follow-up. The primary byte-check metric includes every false alert in sessions containing that operation. These pairs do not change the acceptance decision.</p>
            <h2 style="margin-top:18px">What changed on earlier workloads?</h2>
            <p>On previously studied normal sessions, frozen V3.3 flagged 40 of 320 before midnight and 84 of 320 after midnight. V3.4 flagged 0 in each batch.</p>
            <p>On the older 512-session confirmation set, V3.4 missed fewer changes (60 vs. 68), but raised more false alerts (22 vs. 7). Balanced accuracy fell from 85.35% to 83.98%.</p>
            <p class="note">The midnight batches spanned 8 minutes 51 seconds on December 12–13, 2026 in New York. All archived records predate this model. Long-term stability remains unverified.</p></section>"""
            page=page.replace('</main>',extra+'</main>')
            with (out/'acceptance.html').open('x',encoding='utf8',newline='\n') as f:f.write(page)
            for row in summary['checks']:
                print('Pass' if row['passed'] else 'Fail',row['name'],row['detail'])
            files={p.name:e.sha(p.read_bytes()) for p in sorted(out.iterdir()) if p.name!='manifest.json'}
            (out/'manifest.json').write_bytes(e.encode(files))
        e.require(not dest.exists(),'Output appeared during processing')
        out.rename(dest)
    page=dest/('acceptance.html' if summary else 'index.html')
    print('Open',page.resolve())
    return page

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    for action,helptext in [('demo','Rebuild the packaged evaluation'),('run','Verify the four private VM batches and rebuild the evaluation'),
         ('logs','Score authorized Ubuntu log slices'),('collect','Collect scoped normalized sessions from native logs'),
         ('score','Analyze a normalized capture'),('train','Fit and calibrate a V3.4 profile on reviewed normal lab batches')]:
        z=sub.add_parser(action,help=helptext)
        z.add_argument('--out',type=Path,required=action!='demo',help='New file for train/collect, new directory otherwise')
        if action not in ('train','collect'):z.add_argument('--open',action='store_true')
        if action=='run':z.add_argument('--base',type=Path,required=True)
        if action=='train':
            z.add_argument('--train',type=Path,required=True);z.add_argument('--cal',type=Path,required=True)
        if action in ('logs','score','collect'):z.add_argument('--model',type=Path,required=True)
        if action=='score':z.add_argument('--capture',type=Path,required=True)
        if action in ('logs','collect'):
            for name in ('auth','audit'):z.add_argument('--'+name,type=Path,nargs='+' if action=='collect' else None,required=True)
        if action=='collect':z.add_argument('--scope',type=Path,required=True)
    a=p.parse_args()
    dest=a.out or HERE/'runs'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    e.require(not dest.exists(),'Output exists. Specify a different name.')
    summary=None
    if a.cmd in ('demo','run'):
        model,result,summary=demo(e.load(HERE/'sample.json'),getattr(a,'base',None))
    elif a.cmd=='train':
        model=v.fit(lab(a.train,'train')[0],lab(a.cal,'calibration')[0])
        e.save(dest,model)
        print('Trained',dest,model['model_hash'])
        return
    else:
        model=v.validate(e.load(a.model))
        if a.cmd=='collect':
            cap=collect(a.auth,a.audit,model['accounts'],e.load(a.scope))
            e.save(dest,cap)
            print('Capture',dest,cap['quality'])
            return 0 if cap['rows'] else 2
        if a.cmd=='logs':cap=packet(*ingest.read_logs(a.auth,a.audit,model['accounts']))
        else:cap=e.load(a.capture)
        e.require(cap['schema']=='sp110.capture.1','Unknown capture schema')
        rows=v.detect(model,cap['rows'])
        result=ev.basic_report(model,rows,cap['quality'],'Log replay')
    page=publish(dest,model,result,summary)
    if a.open:
        import webbrowser
        webbrowser.open(page.resolve().as_uri())
    return 0 if result['sessions'] else 2

if __name__=='__main__':
    try:sys.exit(main())
    except (TypeError,IndexError,ValueError,OSError,KeyError) as exc:
        print('Input or output error:',exc,file=sys.stderr)
        sys.exit(2)
