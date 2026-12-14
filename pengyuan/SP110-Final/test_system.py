"""Offline integrity, reproducibility, acceptance and failure-mode checks."""
import unittest,copy,tempfile
from pathlib import Path
import engine as e
import model34 as m
import evaluate34 as ev
import sp110,ingest

root=Path(__file__).resolve().parent
s=e.load(root/'sample.json')
bundle,report,summary=sp110.demo(s)
x=s['test'][0]

class Acceptance(unittest.TestCase):
    def test_artifact_hashes(self):
        for name,h in e.load(root/'Results/manifest.json').items():
            self.assertEqual(e.sha((root/'Results'/name).read_bytes()),h)
    def test_all_decisions(self):
        self.assertEqual(e.load(root/'Results/report.json')['sessions'],report['sessions'])
        self.assertEqual(e.load(root/'Results/summary.json'),summary)
        self.assertEqual(e.load(root/'Results/model.json')['model'],bundle['model'])
        self.assertEqual(len(summary['rows']),1152)
    def test_acceptance(self):
        self.assertEqual([c['name'] for c in summary['checks'] if not c['passed']],['False alerts on normal byte checks'])
        self.assertEqual(len(summary['checks']),10)
        for k,expected in [('frozen',(104,81,23)),('refit',(31,18,34)),('v34',(15,10,21))]:
            z=ev.metrics([a for a in summary['rows'] if a['model']==k])
            self.assertEqual((z['fp'],z['wc_fp'],z['fn']),expected)
    def test_dates(self):
        self.assertRaises(ValueError,m.fit,s['cal'],s['train'])
        self.assertRaises(ValueError,e.check_rows,[dict(x,started_utc='2026-12-13')])
    def test_reject_injected_data(self):
        for r in (dict(x,label='normal'),dict(x,seed=4),dict(x,argv=[]),dict(x,operations=[])):
            self.assertRaises(ValueError,e.check_rows,[r])
        self.assertRaises(ValueError,e.check_rows,[x,dict(x,id='xyz')])
    def test_missing_user(self):
        for r in (dict(x,uid=9000),dict(x,user='untrained'),dict(x,programs=['unseen'],operations=['other'])):
            d=m.detect(bundle,[r])[0]
            self.assertIsNone(d['score'])
            self.assertEqual(d['verdict'],'Unscored')
    def test_model_identity(self):
        old=copy.deepcopy(bundle)
        old['model']['thresholds']['alice']+=.1
        self.assertRaises(ValueError,m.validate,old)
        self.assertRaises(ValueError,m.validate,s['frozen'])
        self.assertRaises(ValueError,e.validate_model,bundle)
    def test_calibration(self):
        for user,t in bundle['model']['thresholds'].items():
            vals=sorted(m.explain(bundle['model'],r)['score'] for r in s['cal'] if r['user']==user)
            self.assertEqual(len(vals),48)
            self.assertEqual(t,vals[43])
        for r in m.detect(bundle,s['cal']):
            if r['score']==r['threshold']:self.assertEqual(r['verdict'],'Normal')
    def test_local_explanation(self):
        for r in report['sessions']:
            a,b=r['window']
            self.assertTrue(1<=a<=b<=len(r['operations']) and b-a<6)
            self.assertTrue(len(r['signals'])<=2)
            self.assertTrue(all(a<=x['step']<=b and x['weight']<=1.4 and r['operations'][x['step']-1]==x['operation'] for x in r['signals']))
            self.assertEqual(r['score'],round(sum(x['weight'] for x in r['signals'])+r['deficit'],12))
    def test_byte_sensitivity(self):
        for name in ('train','cal','test','later'):
            for r in s[name]:
                if 'wc.bytes' not in r['operations']:continue
                alt=dict(r,operations=['wc.lines' if op=='wc.bytes' else op for op in r['operations']])
                self.assertEqual(m.explain(bundle['model'],r)['score'],m.explain(bundle['model'],alt)['score'])
        self.assertEqual(e.load(root/'diagnostics.json')['byte_check']['observed']['v34']['changed_scores'],0)
    def test_original_sessions_and_labels(self):
        plain=m.detect(bundle,s['test']+s['later'])
        self.assertTrue(all(not r['label'] and not r['scenario'] for r in plain))
        self.assertEqual([x['score'] for x in plain],[x['score'] for x in report['sessions']])
        self.assertEqual(len({x['group'] for x in s['labels'].values()}),192)
        self.assertEqual(len({x['id'] for n in ('train','cal','test','later') for x in s[n]}),960)
    def test_unavailable_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'empty.log';p.write_bytes(b'')
            a=sp110.collect([p],[p],bundle['accounts'],e.load(root/'examples/scope.json'))
            self.assertEqual(a['rows'],[])
            self.assertGreater(a['quality']['rejected'],0)
    def test_example(self):
        a,b=root/'examples/auth.log',root/'examples/audit.log'
        result=sp110.collect([a],[b],bundle['accounts'],e.load(root/'examples/scope.json'))
        self.assertEqual(result,sp110.packet(*ingest.read_logs(a,b,bundle['accounts'])))
        self.assertEqual(len(result['rows']),8)
        self.assertTrue(all('argv' not in r for r in result['rows']))
        self.assertEqual(result['quality']['rejected'],0)
    def test_no_overwrite(self):
        self.assertRaises(ValueError,sp110.publish,root/'Results',bundle,report,summary)

if __name__=='__main__':unittest.main(verbosity=2)
