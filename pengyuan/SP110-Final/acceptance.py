"""Build the offline SP-110 model acceptance page using only the standard library."""
import json


def render(summary):
    """Compare three predictions per session, with one consistent label and identity."""
    seen = {}
    for row in summary["rows"]:
        key = (row["batch"], row["id"])
        identity = tuple(row[k] for k in ("user", "session", "label", "group", "wc"))
        reference, models = seen.setdefault(key, (identity, set()))
        if identity != reference or row["model"] in models:
            raise ValueError("Conflicting or duplicate session predictions")
        if (row["batch"] not in ("test", "later") or row["alert"] not in (0, 1)
                or row["wc"] not in (0, 1) or row["label"] not in ("normal", "controlled_anomaly")):
            raise ValueError("Unexpected prediction category")
        models.add(row["model"])
    if any(models != {"frozen", "refit", "v34"} for _, models in seen.values()):
        raise ValueError("Each session requires all three models")
    payload = json.dumps(summary, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    for literal, code in (("<", r"\u003c"), (">", r"\u003e"), ("&", r"\u0026")):
        payload = payload.replace(literal, code)
    return _HTML.replace("<!--DATA-->", payload)


_HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SP-110 / Model acceptance</title>
<style>
*{box-sizing:border-box}
:root{--navy:#102b42;--ink:#152f48;--grey:#526779;--line:#d8e3ea;--mint:#057666;--red:#b24424;--base:#597595;--blue:#175984}
body{margin:0;background:#f2f6f8;color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,sans-serif;font-variant-numeric:tabular-nums}
.wrap,main,footer{max-width:1250px;margin:auto;padding:0 26px}
header{background:var(--navy);color:#fff}header .wrap{min-height:68px;padding-block:10px}
.flex,.spread,.tools,.brand,nav{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.spread{justify-content:space-between}.brand{font-size:17px;font-weight:600}.brand i{font-style:normal;color:#84a2b5}
nav a{display:inline-block;padding:8px 12px;border-radius:6px;color:#fff;font-size:13px;font-weight:600;text-decoration:none;border:1px solid #547087}
nav a:first-child{color:var(--navy);background:#96e6d9;border-color:transparent}nav a:hover{text-decoration:underline}
h1,h2,p{margin:0}h1{font-size:29px;line-height:1.2;letter-spacing:-.025em;margin:3px 0 7px}h2{font-size:17px;letter-spacing:-.012em}
small,.note,footer{color:var(--grey);font-size:12px}.intro{padding:24px 0 17px}.over{font-size:11px;color:var(--mint);font-weight:700;letter-spacing:.12em}
.grid{display:grid;gap:15px;grid-template-columns:repeat(4,minmax(0,1fr));margin:15px 0}
.duo{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}.card{min-width:0;background:white;border:1px solid var(--line);border-radius:12px;padding:17px 19px;box-shadow:0 2px 3px #0d293205}
.tools{gap:10px}.tabs{display:flex;padding:3px;border-radius:8px;background:#e3ecf1}#summary{border:none}
button,select,input{font:inherit;font-size:13px;min-width:0;background:white;color:var(--ink);border:1px solid #c6d7e3;border-radius:7px;padding:8px 11px;max-width:100%}
button,select,summary{cursor:pointer}button{font-weight:600}button:disabled{opacity:.45;cursor:default}
button:focus-visible,a:focus-visible,input:focus-visible,summary:focus-visible,select:focus-visible{outline:3px solid #338ae0;outline-offset:2px}
.tabs button{border:0;background:transparent;border-radius:6px;padding:7px 15px;color:#406079}
.tabs [aria-pressed=true]{background:white;color:var(--ink);box-shadow:0 1px 3px #102b4220}
button:hover:not(:disabled){background:#eaf6f6}.tabs button:hover{background:#f5fcff}
.label{font-weight:600;font-size:13px;color:#405b71}
.num{font-size:29px;line-height:1.25;letter-spacing:-.02em;margin:7px 0 5px;display:flex;align-items:baseline;gap:9px;flex-wrap:wrap}
.num b{font-weight:650}.num small{letter-spacing:0}
.good{color:var(--mint)}.bad{color:var(--red)}.pill{display:inline-block;border-radius:6px;background:#edf3f6;font-weight:600;font-size:12px;padding:4px 8px}
.pill.good{background:#def5ef}.pill.bad{background:#fff0e9}.small{font-size:12px}
.table{max-width:100%;overflow-x:auto;margin-top:12px}
table{border-collapse:collapse;width:100%;text-align:right;font-size:13px}
td,th{padding:10px 9px;white-space:nowrap;border-bottom:1px solid #e3ebf0}
th{font-size:12px;color:var(--grey);font-weight:500;background:#f5f8fa}td:first-child,th:first-child{text-align:left}tbody tr:last-child td{border-bottom:0}
.primary td{font-weight:650;color:#056856;background:#edf9f6}
.trail{display:inline-block;width:58px;background:#dfe9ef;border-radius:4px;height:7px;margin-left:10px;vertical-align:middle;overflow:hidden}
.trail i{display:block;background:#6889a8;height:100%;border-radius:4px}.primary .trail i{background:#09927f}
.foot{margin-top:11px}.cell{padding:0;background:none;color:var(--blue);border:0;border-radius:3px}
.emph td{background:#edf9f6}.dot{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:5px;background:#748fad}.dot.later{background:#0b9380}
.chart{display:grid;grid-template-columns:90px minmax(44px,1fr) 52px;align-items:center;gap:4px 12px;font-size:12px;margin:16px 0 12px}
.chart b{grid-row:span 2;font-weight:600}.chart span{text-align:right}
.strip{background:#eaf0f4;height:9px;border-radius:3px}.strip i{display:block;height:100%;border-radius:3px;background:#748fad}.strip i.later{background:#0b9380}
.chart .gap{grid-column:1/-1;height:4px}
details.card{margin-bottom:15px}summary{font-weight:600;font-size:15px}summary .pill{margin-left:8px}
.rule{display:flex;gap:12px;align-items:flex-start;border-top:1px solid #e3ebf0;padding:11px 0 2px;margin-top:9px;overflow-wrap:anywhere}
.rule .pill{flex:none}.rule b{font-size:13px}
.switch{color:var(--grey);font-size:12px;display:inline-flex;align-items:center;gap:7px}
.findings td{white-space:normal}.findings small{display:block;white-space:nowrap}.findings td:first-child{overflow-wrap:anywhere;min-width:130px;max-width:260px}
.findings td:nth-child(2){min-width:90px}.findings td:nth-child(n+3){min-width:93px}
footer{padding-bottom:22px}.mono{font-family:Consolas,monospace}.fine{font-size:13px;color:var(--grey)}
@media(max-width:1030px){.grid{gap:10px}.duo{grid-template-columns:1fr}.card{padding:15px}.trail{width:35px;margin-left:6px}.num{font-size:26px}}
@media(max-width:820px){main,.wrap,footer{padding-inline:14px}.grid:not(.duo){grid-template-columns:repeat(2,minmax(0,1fr))}
.brand{font-size:15px;gap:8px}nav a{padding:6px 9px;font-size:12px}header .wrap{gap:8px}.intro{padding:17px 0 12px}h1{font-size:24px}
.card{padding:13px}.trail{display:none}th,td{padding:8px 6px}.switch{gap:4px}.switch select,select,input{font-size:12px;padding:7px}
.tools{gap:7px}.tabs button{padding:6px 10px}.num{gap:4px;font-size:24px}.num small{font-size:11px}.label{font-size:12px}
.model tbody tr{display:grid;grid-template-columns:repeat(2,1fr);padding:9px 0;border-top:1px solid var(--line)}
.model thead{display:none}.model .primary{background:#edf9f6}.model td{display:flex;justify-content:space-between;gap:5px;border:0;padding:4px 7px;white-space:normal}
.model td:before{content:attr(data-k);color:var(--grey);font-weight:400;font-size:12px}.model td:first-child{grid-column:1/-1;font-weight:650}
.model td:first-child:before{display:none}.model td:last-child{grid-column:1/-1}
.account td,.account th{padding:8px 3px;font-size:12px}.account button{font-size:12px}.chart{gap:4px 6px}.findings td,.findings th{font-size:12px}}
@media(max-width:560px){.model tbody tr{grid-template-columns:1fr}.fine{font-size:12px}.switch select{max-width:220px}
.num{flex-direction:column}.card{padding:12px}.grid{gap:9px;margin:11px 0}
.findings thead{display:none}.findings tr{display:grid;grid-template-columns:1fr 1fr;border-top:1px solid var(--line);padding:9px 0;column-gap:4px}
.findings td{border:0;padding:3px;display:flex;align-items:baseline;gap:10px;justify-content:space-between}.findings td:nth-child(n+3){grid-column:1/-1}
.findings td:nth-child(n+3):before{content:attr(data-k);margin-right:auto;color:var(--grey)}.findings td:nth-child(2){justify-content:flex-end}
.findings td:first-child{display:block}.findings td:first-child small{white-space:normal}}
</style></head><body>
<header><div class="spread wrap"><div class="brand">
<svg width="31" height="36" viewBox="0 0 33 38" fill="none" stroke="#77e5d6" stroke-width="2.3" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="M16.5 2 31 8V18Q31 29 16.5 36 2 29 2 18V8Z"/><path d="m9 14 5 5-5 5m8 0h6"/></svg>
SP-110 <i>/</i> Model acceptance</div>
<nav><a href="index.html">V3.4 session explorer ↗</a><a href="predictions.csv" download>Predictions CSV ↓</a></nav></div></header>
<main>
<section class="spread intro"><div><div class="over">LINUX BEHAVIOR MONITORING</div>
<h1>V3.4 evaluation</h1><p id="period" class="fine"></p></div>
<div class="tools"><div class="tabs" role="group" aria-label="Batch">
<button data-batch="all" aria-pressed="true">Overall</button><button data-batch="test" aria-pressed="false">Test</button><button data-batch="later" aria-pressed="false">Later</button></div>
<select id="user" aria-label="Account"><option value="">All accounts</option></select></div></section>
<div class="spread"><div class="flex"><p class="fine" id="counts" aria-live="polite"></p><button id="summary" class="pill"></button></div><label class="switch">Compare V3.4 with
<select id="base"><option value="frozen">V3.3 detail frozen</option><option value="refit">V3.3 detail retrained</option></select></label></div>
<div class="grid" id="metrics"></div>
<section class="card"><div class="spread"><h2>Same sessions, three models</h2><span id="samples" class="pill"></span></div>
<div class="table"><table class="model"><thead><tr><th>Model</th><th>wc -c false alerts</th><th>Two-step misses</th><th>False positive rate</th><th>Recall</th><th>Balanced accuracy</th></tr></thead><tbody id="models"></tbody></table></div>
<p class="note foot" id="training"></p>
<p class="note">The wc -c subset includes only normal sessions with that operation. Balanced accuracy averages recall and the share of normal sessions cleared.</p></section>
<div class="grid duo">
<section class="card"><div class="spread"><h2>V3.4 by account</h2><button id="all-users" class="cell">All accounts</button></div>
<div class="table"><table class="account"><thead><tr><th>Account</th><th>wc -c FP</th><th>Misses</th><th>FPR</th><th>Bal. acc.</th></tr></thead><tbody id="accounts"></tbody></table></div>
<p class="note foot">Select an account to filter the comparison. FP counts false positives. FPR is their share of normal sessions.</p></section>
<section class="card"><div class="spread"><h2>Batch stability</h2><select id="measure" aria-label="Stability metric">
<option value="fpr">False positive rate</option><option value="bal">Balanced accuracy</option><option value="miss">Two-step miss rate</option><option value="wc">wc -c false positive rate</option></select></div>
<div class="flex note foot"><span><i class="dot"></i>Test</span><span><i class="dot later"></i>Later</span><span id="scope"></span></div>
<div id="bars"></div><p class="note">Both batches ran on the same Linux VM on one day. Scripted activity can reveal short-term variation. Longer-term stability remains untested here.</p></section>
</div>
<details id="checks" class="card"><summary>Acceptance checks <span id="status" class="pill"></span></summary>
<p class="note foot">These checks cover the full run. The filters above do not change them.</p><div id="rules"></div></details>
<section class="card"><div class="spread"><h2>Session review</h2><div class="tools">
<input type="search" id="query" placeholder="SSH, group or user" aria-label="Search sessions">
<select aria-label="Session outcome" id="outcome"><option value="errors">Any model error</option><option value="fp">V3.4 wc -c false alerts</option>
<option value="miss">V3.4 missed changes</option><option value="fixed">Fixed by V3.4</option><option value="new">New V3.4 errors</option><option value="all">All sessions</option></select></div></div>
<p class="note foot" id="guide"></p>
<div class="table"><table class="findings"><thead><tr><th>Account · SSH</th><th>Expected</th><th>V3.3 frozen</th><th>V3.3 retrained</th><th>V3.4</th></tr></thead><tbody id="review"></tbody></table></div>
<div class="spread foot"><span id="range" class="note" aria-live="polite"></span><div class="tools"><button id="prev">Previous</button><button id="next">Next</button></div></div></section>
</main>
<footer class="spread foot"><span>SP-110 · Offline evaluation</span><span>Controlled changes simulate departures from an account’s usual behavior.</span></footer>
<script id="payload" type="application/json"><!--DATA--></script>
<script>
'use strict';
const $=id=>document.getElementById(id);
const data=JSON.parse($('payload').textContent);
const names={frozen:'V3.3 detail frozen',refit:'V3.3 detail retrained',v34:'V3.4'};
const short={frozen:'V3.3 frozen',refit:'V3.3 retrained',v34:'V3.4'};
const keys=Object.keys(names), pairs=new Map();
for(const row of data.rows){
 const key=JSON.stringify([row.batch,row.id]);
 if(!pairs.has(key))pairs.set(key,{...row,pred:{}});
 pairs.get(key).pred[row.model]=row;
}
const all=[...pairs.values()],users=[...new Set(all.map(x=>x.user))].sort();
let batch='all',page=0,scope=[];
const limit=6;
const text=(id,value)=>$(id).textContent=value;
function add(to,tag,label='',cls=''){
 const node=document.createElement(tag);
 node.textContent=label;if(cls)node.className=cls;to.append(node);return node;
}
function cell(tr,key,label,cls=''){
 const td=add(tr,'td',label,cls);td.dataset.k=key;return td;
}
function clear(id){$(id).replaceChildren();return $(id)}
const when=t=>new Date(t).toLocaleString('en-US',{timeZone:'America/New_York',month:'short',day:'numeric',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
const percent=x=>x===null?'—':(x*100).toFixed(1)+'%';
const ratio=(a,b)=>b?a/b:null;
const fraction=(n,d)=>d?n+' / '+d:'—';
const normal=x=>x.label==='normal';
const error=(x,m)=>Boolean(x.pred[m].alert)===normal(x);
function stats(rows,m){
 let n=0,fp=0,w=0,wfp=0,fn=0;
 for(const x of rows){
  if(normal(x)){n++;if(error(x,m))fp++;if(x.wc){w++;if(error(x,m))wfp++}}
  else if(error(x,m))fn++;
 }
 const changes=rows.length-n,recall=ratio(changes-fn,changes),fpr=ratio(fp,n);
 return {n,changes,fp,w,wfp,fn,fpr,recall,bal:n&&changes?(recall+1-fpr)/2:null,miss:ratio(fn,changes),wc:ratio(wfp,w)};
}
function tile(title,value,denom,delta,increase,suffix){
 const t=add($('metrics'),'section','','card');add(t,'div',title,'label');
 const v=add(t,'div','','num');add(v,'b',value);add(v,'small',denom||'');
 const d=delta===null?null:Number(delta.toFixed(suffix?1:0));
 add(t,'span',d===null?'No comparison':d===0?'No change':(d>0?'+':'−')+Math.abs(d).toFixed(suffix?1:0)+(suffix?' pp':'')+' vs baseline',
  'small '+(!d?'note':(d>0)===increase?'good':'bad'));
}
function draw(){
 const rows=all.filter(x=>batch==='all'||x.batch===batch);
 scope=rows.filter(x=>!$('user').value||x.user===$('user').value);
 const a=stats(scope,'v34'),b=stats(scope,$('base').value);
 text('counts',scope.length+' SSH sessions · '+a.n+' normal · '+a.changes+' two-step changes');
 text('samples',scope.length*3+' predictions');
 clear('metrics');
 tile('wc -c false alerts',a.w?a.wfp:'—',a.w?'of '+a.w+' normal':'No wc -c subset',a.w?a.wfp-b.wfp:null,false,false);
 tile('Two-step misses',a.changes?a.fn:'—',a.changes?'of '+a.changes+' changes':'No changes',a.changes?a.fn-b.fn:null,false,false);
 tile('False positive rate',percent(a.fpr),fraction(a.fp,a.n),a.n?100*(a.fpr-b.fpr):null,false,true);
 tile('Balanced accuracy',percent(a.bal),'V3.4',a.bal===null?null:100*(a.bal-b.bal),true,true);
 const models=clear('models');
 for(const k of keys){
  const m=stats(scope,k),r=add(models,'tr','',k==='v34'?'primary':'');
  cell(r,'Model',names[k]);cell(r,'wc -c false alerts',fraction(m.wfp,m.w));cell(r,'Two-step misses',fraction(m.fn,m.changes));
  for(const [v,name] of [[m.fpr,'False positive rate'],[m.recall,'Recall'],[m.bal,'Balanced accuracy']]){
   const box=cell(r,name,percent(v));
   if(v!==null)add(add(box,'span','','trail'),'i').style.width=100*v+'%';
  }
 }
 const account=clear('accounts');
 for(const u of users){
  const m=stats(rows.filter(x=>x.user===u),'v34'),r=add(account,'tr','',$('user').value===u?'emph':'');
  add(add(r,'td'),'button',u,'cell').onclick=()=>{$('user').value=u;draw()};
  for(const s of [fraction(m.wfp,m.w),fraction(m.fn,m.changes),percent(m.fpr),percent(m.bal)])add(r,'td',s);
 }
 $('all-users').disabled=!$('user').value;
 text('guide','Each result shows score / threshold. Fixes and new errors use '+names[$('base').value]+' as the baseline. Compare decisions within each model.');
 chart();review(true);
}
function chart(){
 const body=clear('bars'),key=$('measure').value,byUser=all.filter(x=>!$('user').value||x.user===$('user').value);
 const plot=add(body,'div','','chart');
 text('scope',($('user').value||'All accounts')+' · 0–100%');
 for(const m of keys){
  add(plot,'b',short[m]);
  for(const t of ['test','later']){
   const val=stats(byUser.filter(x=>x.batch===t),m)[key];
   const strip=add(plot,'div','','strip');
   strip.title=short[m]+' · '+t+' · '+percent(val);
   add(strip,'i','',t).style.width=(val||0)*100+'%';
   const s=add(plot,'span',percent(val));s.setAttribute('aria-label',strip.title);
  }
  add(plot,'div','','gap');
 }
}
function review(reset){
 if(reset)page=0;
 const query=$('query').value.trim().toLowerCase(),model=$('base').value,mode=$('outcome').value;
 const subset=scope.filter(x=>{
  if(![x.id,x.user,x.session,x.group,x.batch].join(' ').toLowerCase().includes(query))return false;
  const wrong=error(x,'v34'),prior=error(x,model);
  return {errors:keys.some(m=>error(x,m)),fp:wrong&&normal(x)&&x.wc,miss:wrong&&!normal(x),fixed:prior&&!wrong,new:!prior&&wrong,all:true}[mode];
 });
 const start=page*limit,body=clear('review');
 for(const x of subset.slice(start,start+limit)){
  const row=add(body,'tr');row.dataset.key=x.id;
  const info=add(row,'td',x.user+' · '+x.session);info.title=x.id;add(info,'small',x.batch+' · '+x.group);
  add(row,'td',normal(x)?x.wc?'Normal · wc -c':'Normal':'Two-step change');
  for(const k of keys){
   const p=x.pred[k],bad=error(x,k);
   const td=cell(row,short[k],'');
   add(td,'b',bad?(normal(x)?'False alert':'Missed'):(normal(x)?'Cleared':'Detected'),bad?'bad':'good');
   const hint=add(td,'small',p.score.toFixed(3)+' / '+p.threshold.toFixed(3));hint.title=p.score+' / '+p.threshold;
  }
 }
 text('range',subset.length?(start+1)+'–'+Math.min(start+limit,subset.length)+' of '+subset.length+' sessions':'No matching sessions');
 $('prev').disabled=page===0;$('next').disabled=start+limit>=subset.length;
}
for(const el of document.querySelectorAll('[data-batch]'))el.onclick=()=>{
 batch=el.dataset.batch;
 for(const tab of document.querySelectorAll('[data-batch]'))tab.setAttribute('aria-pressed',String(tab===el));
 draw();
};
for(const u of users)add($('user'),'option',u).value=u;
$('all-users').onclick=()=>{$('user').value='';draw()};
$('user').onchange=$('base').onchange=draw;$('measure').onchange=chart;
$('query').oninput=$('outcome').onchange=()=>review(true);
$('prev').onclick=()=>{page--;review(false)};$('next').onclick=()=>{page++;review(false)};
text('period',when(data.start_utc)+' – '+when(data.end_utc)+' · New York');
text('training','Retraining used '+data.train_n+' training sessions and '+data.cal_n+' calibration sessions. Changes in rates are shown in percentage points (pp).');
const n=data.checks.length,passed=data.checks.filter(c=>c.passed).length;
text('status',n?passed+' / '+n+' passed':'No checks supplied');
if(n)$('status').classList.add(passed===n?'good':'bad');
text('summary',n?'Full run · '+passed+' / '+n+' checks passed ↓':'No checks supplied');
if(n)$('summary').classList.add(passed===n?'good':'bad');
$('summary').onclick=()=>{$('checks').open=true;$('checks').scrollIntoView();$('checks').querySelector('summary').focus()};
$('checks').open=passed<n;
for(const c of data.checks){
 const row=add($('rules'),'div','','rule');add(row,'span',c.passed?'Pass':'Fail','pill '+(c.passed?'good':'bad'));
 const copy=add(row,'div');add(copy,'b',c.name);add(copy,'p',c.detail,'fine');
}
draw();
</script></body></html>"""
