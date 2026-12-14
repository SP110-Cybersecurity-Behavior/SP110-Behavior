"""Standalone, offline session dashboard. Data enters the DOM through textContent."""
import json
import math


def render(report):
    """Return one self-contained HTML document for a machine-readable report."""
    rows = report["sessions"]
    if len({x["id"] for x in rows}) != len(rows):
        raise ValueError("Duplicate observation ID")
    for row in rows:
        if len(row["operations"]) != len(row["programs"]):
            raise ValueError("Misaligned operation sequence")
        tag = row["verdict"]
        if tag == "Unscored":
            continue
        value, limit = row["score"], row["threshold"]
        if not all(isinstance(v, (int, float)) and math.isfinite(v) for v in (value, limit)):
            raise ValueError("Missing score or threshold")
        if tag != ("Alert" if value > limit else "Normal"):
            raise ValueError("Verdict disagrees with strict threshold")
    encoded = json.dumps(report, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    for literal, code in (("<", r"\u003c"), (">", r"\u003e"), ("&", r"\u0026")):
        encoded = encoded.replace(literal, code)
    return _PAGE.replace("<!--REPORT-->", encoded)


_PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SP-110 · Linux session monitor</title>
<style>
*{box-sizing:border-box}
:root{--ink:#122b42;--quiet:#50657a;--line:#d8e2e8;--canvas:#f3f6f8;--alert:#b54325;--positive:#047568;--na:#687b92;--navy:#102b42;--blue:#185996}
body{margin:0;background:var(--canvas);color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,sans-serif;font-variant-numeric:tabular-nums}
button,input,select{font:inherit;color:inherit;border-radius:7px;border:1px solid #cbd8e1;background:white;padding:8px 12px;min-width:0;max-width:100%}
button,select{cursor:pointer}button{font-weight:600}
button:hover:not(:disabled),select:hover{background:#edf4f9}button:disabled{opacity:.45;cursor:default}
button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:3px solid #46a7e4;outline-offset:2px}
h1,h2,h3,p{margin:0}h1{font-size:29px;line-height:1.25;letter-spacing:-.028em}h2{font-size:17px;line-height:1.45;letter-spacing:-.012em}h3{font-size:14px}
code,.mono{font-family:Consolas,"Liberation Mono",monospace;overflow-wrap:anywhere}code{font-size:13px}
small,.note,footer{color:var(--quiet);font-size:12px}footer{padding:14px 0 8px}.wrap,main{width:min(1280px,100%);margin:auto;padding:0 28px}
main{padding-top:24px;padding-bottom:16px}
header{background:var(--navy);color:white}
.row,.spread,.logo,.tabs,.nav,.status,.pills,.item,.filters{display:flex;align-items:center;flex-wrap:wrap;gap:10px}
.spread{justify-content:space-between}.nav{gap:35px;min-height:72px}.logo{gap:12px}.logo b{font-size:19px;letter-spacing:-.025em}
.logo small{display:block;letter-spacing:.12em;font-size:10px;font-weight:600;color:#b4c9d9}
.tabs{gap:6px}.tabs button{position:relative;border:0;background:none;padding:23px 16px;min-height:72px;color:#c5d5e4;border-radius:0}
.tabs button[aria-current=true]{color:white}.tabs button[aria-current=true]::after{content:"";height:3px;background:#53e2c9;position:absolute;bottom:0;left:12px;right:12px;border-radius:4px 4px 0 0}
.tabs button:hover:not(:disabled){background:#1a3a55;color:#fff}.status{font-size:12px;color:#c8dce9;margin-left:auto;gap:8px}.status b{color:#98f1db}
.eyebrow{color:var(--positive);text-transform:uppercase;letter-spacing:.13em;font-size:11px;font-weight:700;margin-bottom:5px}
.intro{margin-bottom:18px}.intro p{margin-top:6px;color:var(--quiet);font-size:13px}
.link{color:var(--blue);background:transparent;padding:2px 0;border:none;font-size:13px}.link:hover:not(:disabled){background:transparent;text-decoration:underline}
.cta{background:var(--navy);border-color:var(--navy);color:white;padding:10px 16px;white-space:nowrap}
.cta:hover:not(:disabled){background:#1a4769}
.grid,.kpis,.split,.cols,.study{display:grid;gap:16px;align-items:start;margin-bottom:16px}.grid{grid-template-columns:1.45fr 1fr}.cols{grid-template-columns:1fr 1fr}.split{grid-template-columns:1.18fr 1fr}.study{grid-template-columns:repeat(3,1fr)}
.kpis{grid-template-columns:repeat(4,1fr)}.card,.kpi{border:1px solid var(--line);background:white;border-radius:12px;min-width:0;padding:18px 20px;box-shadow:0 2px 3px #18344b04}
.grid>.card,.cols>.card,.study>.card,.kpi{align-self:stretch}
.kpi{text-align:left;font-weight:400;padding:15px 18px}.kpi:hover:not(:disabled){background:#fcfeff;border-color:#85afc7}
.kpi .label{font-size:13px;font-weight:600;color:var(--quiet)}.kpi strong{display:block;font-weight:650;font-size:31px;letter-spacing:-.03em;margin:1px 0}
.tag{display:inline-flex;align-items:center;border-radius:6px;font-size:12px;font-weight:600;background:#eef3f7;color:#35536b;padding:4px 8px;white-space:nowrap}
.tag.Alert{background:#fcebe4}.tag.Normal{background:#ddf5ee}.tag.Unscored{background:#edf0f5}
.Alert{color:var(--alert)}.Normal{color:var(--positive)}.Unscored{color:#50657b}.dot{width:8px;height:8px;display:inline-block;border-radius:3px;background:currentColor;flex-shrink:0;margin-right:7px}
.bars{margin:18px 0 12px}.bar{display:grid;grid-template-columns:78px 1fr 132px;align-items:center;gap:12px;margin:9px 0}.bar label,.bar .note{text-align:right}
.bar button{text-align:left;font-size:14px;font-weight:600}.track{height:16px;border-radius:5px;overflow:hidden;display:flex;background:#edf2f6}
.track span{display:block}.track .Normal{background:#179989}.track .Alert{background:#df6941}.track .Unscored{background:#91a2b7}
.legend{display:flex;gap:13px;flex-wrap:wrap;font-size:12px;font-weight:600}.legend .Normal .dot{color:#179989}.legend .Alert .dot{color:#df6941}.legend .Unscored .dot{color:#91a2b7}
.mstat{display:grid;grid-template-columns:1fr 1fr;gap:12px 20px;margin:14px 0}.mstat>div{min-width:0}.mstat b{font-size:21px;line-height:1.35;display:block}.mstat small{display:block}
.divider{border-top:1px solid #e1e9ee;margin:14px 0}.notice{background:#ecf4f9;color:#264c67;border:1px solid #cddfea;border-radius:9px;padding:12px 15px;font-size:13px;margin-bottom:16px;overflow-wrap:anywhere}
.warn{background:#fff4e3;border-color:#f2dab3;color:#834004}.summary{font-size:13px;color:var(--quiet);margin:7px 0}
.table{overflow:auto;margin:10px 0}table{width:100%;font-size:13px;text-align:left;white-space:nowrap;border-collapse:collapse}
td,th{padding:10px 9px;border-bottom:1px solid #e6edf1}td:first-child,th:first-child{padding-left:4px}td:last-child,th:last-child{padding-right:4px}
th{font-size:12px;font-weight:600;color:#546c81;background:#f6f9fb}td.num,th.num{text-align:right}td b{font-weight:600}
tr:last-child td{border-bottom:0}tbody tr[data-key]{cursor:pointer}tbody tr[data-key]:hover{background:#eff6fa}tbody tr[aria-selected=true]{background:#e4f4f1;box-shadow:inset 3px 0 #078572}
tr[aria-selected=true] td:first-child{padding-left:8px}.score{display:grid;grid-template-columns:48px minmax(48px,1fr);gap:8px;align-items:center}
.scale{display:block;position:relative;background:#e5edf2;height:7px;border-radius:6px}
.scale i{position:absolute;height:100%;left:0;top:0;border-radius:6px;background:#2b8c87}.scale.Alert i{background:#d8653a}.scale em{width:2px;position:absolute;top:-4px;height:15px;background:#1b3c56}
.wide{margin-bottom:16px}.flow{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin:14px 0}.flow div{border-left:2px solid #bad0dd;padding-left:12px}.flow b{display:block;font-size:17px}
details{margin-top:12px}summary{cursor:pointer;font-size:13px;font-weight:600;color:var(--blue)}.empty{padding:28px 0;text-align:center;color:var(--quiet)}
.filters{gap:10px;margin-bottom:14px;align-items:end}.filters label{display:grid;gap:4px;font-size:12px;color:var(--quiet);font-weight:600;min-width:0;flex:1}
.filters input,.filters select{color:var(--ink);font-size:13px;font-weight:400;width:100%}.filters label:first-child{flex:1.4}
.filters button{font-size:13px}.pager{padding-top:8px}.pager button{font-size:12px;padding:5px 10px}
#detail{overflow-wrap:anywhere}.finding{padding:12px;background:#f1f6f9;border-radius:8px;margin:12px 0;font-size:13px}
#detail .scale{height:9px;margin:17px 4px 9px}
.step{display:grid;grid-template-columns:24px minmax(64px,.8fr) 1.3fr auto;gap:8px;align-items:center;border-bottom:1px solid #e7eef3;padding:7px 9px;font-size:12px}
.step:last-child{border-bottom:none}.step.inwindow{background:#f0f6f9}.step.signal{background:#fff1e9}.step code{font-size:12px}.step .weight{text-align:right;color:#993c1d;font-weight:600}
.explainer{font-size:13px;margin:12px 0;color:var(--quiet)}.comp{display:grid;grid-template-columns:repeat(2,1fr);gap:14px;margin:16px 0}.comp .date{font-size:14px;font-weight:600}
.comp .big{font-size:26px;font-weight:600;display:block;margin-top:4px}.comp .track{margin:8px 0}
.pills{gap:5px}.pills button{font-size:12px;padding:6px 10px}.pills button[aria-pressed=true]{color:#0b6157;border-color:#7dc3b7;background:#def3ee}
[hidden]{display:none!important}
@media(max-width:1070px){.nav{gap:15px}.grid,.split{grid-template-columns:1fr 1fr}.kpi{padding:14px}.filters label{flex-basis:130px}.wide .table{margin-bottom:4px}}
@media(max-width:850px){.nav{gap:0;padding-top:12px}.tabs{order:3;flex:1 0 100%;gap:0;margin-top:6px}.tabs button{padding:14px 13px;min-height:48px}.kpis{grid-template-columns:1fr 1fr}.grid,.cols,.split,.study{grid-template-columns:1fr}.flow{grid-template-columns:repeat(3,1fr)}.wrap,main{padding-left:16px;padding-right:16px}}
@media(max-width:560px){body{font-size:13px}.card,.kpi{padding:14px}.kpi strong{font-size:26px}.kpi .label{font-size:12px}.kpis,.grid,.cols,.split,.study{gap:10px;margin-bottom:10px}.status{flex-direction:column;align-items:flex-end;gap:0}.intro{margin-bottom:14px}h1{font-size:24px}h2{font-size:16px}.tabs{justify-content:space-between}.tabs button{font-size:13px;padding:12px 6px}.bar{grid-template-columns:58px 1fr 94px;gap:8px}.bar .note{font-size:11px}.track{height:13px}.flow{grid-template-columns:1fr 1fr}.filters label:first-child{flex-basis:100%}.filters label{flex-basis:115px}.kpi small{font-size:11px}.logo{gap:8px}.logo b{font-size:17px}.summary{font-size:12px}.step{grid-template-columns:20px 70px 1fr auto;gap:5px;padding:7px 4px}.table table{font-size:12px}.optional{display:none}.score{grid-template-columns:1fr}.score .scale{display:none}td,th{padding:9px 6px}}
</style>
</head>
<body>
<header><div class="wrap nav">
<div class="logo"><svg aria-hidden="true" width="36" height="42" viewBox="0 0 36 42" fill="none" stroke="#76e5cf" stroke-width="2.3" stroke-linejoin="round" stroke-linecap="round"><path d="M18 3 33 9v11c0 8-6 14-15 19C9 34 3 28 3 20V9Z"/><path d="m10 15 6 5-6 5m9 0h7"/></svg><div><b>SP-110</b><small>LINUX AUDIT</small></div></div>
<nav class="tabs" aria-label="Report views"><button id="nav-overview" aria-current="true">Overview</button><button id="nav-sessions">Session explorer</button><button id="nav-stability">Acceptance</button></nav>
<div class="status"><b id="model"></b><span id="mode"></span></div></div></header>
<main>
<noscript>This offline report requires JavaScript to inspect the sessions.</noscript>
<div id="quality-note" class="notice warn" hidden></div>
<section id="overview">
<div class="spread intro"><div><div class="eyebrow">Behavior monitoring</div><h1>SSH session overview</h1><p id="period"></p></div>
<button class="cta" id="open-all">Explore sessions &nbsp; →</button></div>
<div class="kpis" id="kpis"></div>
<div class="grid"><section class="card"><div class="spread"><h2>Activity by account</h2><span class="tag" id="accounts"></span></div>
<div class="bars" id="bars"></div>
<div class="legend"><span class="Normal"><i class="dot"></i>Normal</span><span class="Alert"><i class="dot"></i>Alert</span><span class="Unscored"><i class="dot"></i>Unscored</span></div>
<p class="note" style="margin-top:12px">Select an account to inspect its sessions. Bar length shows the number of sessions.</p></section>
<section class="card" id="performance"></section></div>
<div class="grid">
<section class="card"><div class="spread"><h2>Highest scores above threshold</h2><button class="link" id="all-alerts">All alerts →</button></div>
<p class="summary">Ranked by distance above each account’s threshold.</p><div id="top"></div>
<div class="note">The dark marker shows the personal threshold. Scores are relative to the account’s normal activity.</div></section>
<section class="card"><div class="spread"><h2>Account profiles</h2><span class="tag">Training</span></div>
<p class="summary" id="fit"></p><div id="profiles"></div>
<p class="note">Each threshold comes from a separate normal calibration set. A score strictly above the threshold triggers an alert.</p></section>
</div>
<section class="card wide"><div class="spread"><h2>Processing summary</h2><span class="tag" id="quality"></span></div><div id="flow" class="flow"></div>
<div class="note" id="excluded"></div>
<details><summary>How the detector works</summary>
<p class="explainer">The detector sums the two strongest unusual steps within a six-command window. It adds a penalty when the account performs unusually few characteristic operations. Common actions such as byte checks can carry zero weight. A missing or unknown profile can leave a session unscored.</p>
<p class="note">Model SHA-256 &nbsp;<code id="hash"></code></p></details></section></section>
<section id="sessions" hidden>
<div class="spread intro"><div><div class="eyebrow">Evidence review</div><h1>Session explorer</h1><p>Times are shown in New York local time. Select a row to inspect its evidence.</p></div><button class="link" id="back">← Overview</button></div>
<div class="filters card">
<label>Find a session<input type="search" id="query" placeholder="SSH ID, command or account" autocomplete="off"></label>
<label>Account<select id="account"><option value="">All accounts</option></select></label>
<label>Decision<select id="verdict"><option value="">All decisions</option><option>Alert</option><option>Normal</option><option>Unscored</option></select></label>
<label>Sort by<select id="order"><option value="margin">Threshold margin</option><option value="recent">Newest first</option><option value="old">Oldest first</option><option value="score">Highest score</option></select></label>
<button id="clear">Reset</button></div>
<div class="split">
<section class="card"><div class="spread"><h2>Session log</h2><span class="tag" id="matches" aria-live="polite"></span></div><div id="rows"></div>
<div class="spread pager"><span class="note" id="range"></span><div class="row"><button id="prev">Previous</button><button id="next">Next</button></div></div></section>
<section class="card" id="detail" aria-live="polite" tabindex="-1"></section>
</div></section>
<section id="stability" hidden></section>
<footer class="spread"><span id="stamp"></span><span>Offline snapshot · Alerts identify unusual activity for review.</span></footer>
</main>
<script id="payload" type="application/json"><!--REPORT--></script>
<script>
'use strict';
const $=id=>document.getElementById(id);
const report=JSON.parse($('payload').textContent), data=report.sessions, quality=report.quality;
const valid=x=>Number.isFinite(x), number=x=>valid(x)?x.toLocaleString('en-US'):'—', decimal=x=>valid(x)?x.toFixed(3):'—', percent=x=>valid(x)?(100*x).toFixed(1)+'%':'—';
const isScored=x=>x.verdict!=='Unscored';
function el(name,cls,value){const item=document.createElement(name);if(cls)item.className=cls;if(value!=null)item.textContent=value;return item}
function btn(label,fn,cls='link'){const b=el('button',cls,label);b.onclick=fn;return b}
const text=(id,v)=>$(id).textContent=v;
function format(s,mode='full'){
 const d=new Date(s);
 if(!valid(+d))return 'Time unavailable';
 return d.toLocaleString('en-US',{timeZone:'America/New_York',...(mode==='time'?{}:{month:'short',day:'numeric',...(mode==='full'?{year:'numeric'}:{})}),hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
}
function spread(a,b){const d=el('div','spread');d.append(a,b);return d}
function tag(s,cls=''){return el('span','tag '+cls,s)}
function table(names,rows){
 const d=el('div','table'),t=el('table'),head=t.createTHead().insertRow(),body=t.createTBody();
 for(const [name,cls] of names){const th=el('th',cls,name);th.scope='col';head.append(th)}
 for(const item of rows){
   const tr=body.insertRow();if(item.click){tr.dataset.key=item.key;tr.onclick=item.click;if(item.selected)tr.setAttribute('aria-selected','true')}
   item.cells.forEach((value,i)=>{let td=tr.insertCell();td.className=names[i][1]||'';if(value instanceof Node)td.append(value);else td.textContent=value});
 }
 d.append(t);return d;
}
function stats(fields){
 const d=el('div','mstat');
 for(const [name,value] of fields){const item=el('div');item.append(el('small','',name),el('b','',value));d.append(item)}
 return d;
}
function counts(rows){return ['Alert','Normal','Unscored'].map(v=>rows.filter(x=>x.verdict===v).length)}
function segments(items,scale){
 const t=el('div','track');
 items.forEach(([k,n])=>{let s=el('span',k);s.style.width=(scale?100*n/scale:0)+'%';s.title=k+' · '+n;t.append(s)});
 return t;
}
const limits=data.filter(isScored).flatMap(s=>[s.score,s.threshold]);
const maxScale=1.07*limits.reduce((a,b)=>Math.max(a,b),1);
function scale(r){
 const s=el('div','scale '+r.verdict);
 let i=el('i'),b=el('em');
 i.style.width=Math.min(100,100*r.score/maxScale)+'%';b.style.left=Math.min(100,100*r.threshold/maxScale)+'%';
 s.append(i,b);s.title='Score '+decimal(r.score)+' / threshold '+decimal(r.threshold);return s;
}
const margin=r=>isScored(r)?r.score-r.threshold:-Infinity;
const highest=(a,b)=>margin(b)-margin(a)||Date.parse(b.started_utc)-Date.parse(a.started_utc);
function rowFor(r,compact=false){
 const click=()=>{if(compact)explore('', 'Alert',r.id);else choose(r.id);if(matchMedia('(max-width:850px)').matches)$('detail').scrollIntoView({block:'start'})};
 const u=btn(r.user,ev=>{ev.stopPropagation();click()});u.title='Inspect SSH '+r.session;
 const s=el('div','score');s.append(el('b',r.verdict,isScored(r)?decimal(r.score):'—'));if(isScored(r))s.append(scale(r));
 const cells=[u,format(r.started_utc,'time'),String(r.session),s,compact?decimal(r.threshold):tag(r.verdict,r.verdict)];
 return {cells,key:r.id,selected:!compact&&r.id===selected,click};
}
function summary(){
 text('model',report.version);text('mode',report.mode);text('stamp','Generated '+format(report.generated_utc)+' · New York');text('hash',report.model_hash||'Unavailable');
 const sorted=data.slice().sort((a,b)=>Date.parse(a.started_utc)-Date.parse(b.started_utc));
 text('period',sorted.length?format(sorted[0].started_utc)+' – '+format(sorted.at(-1).started_utc,'short')+' · New York':'No sessions in this report');
 const [alerts,normal,na]=counts(data),scored=alerts+normal;
 const cards=[['SSH sessions',data.length,number(scored)+' scored',''],['Alerts',alerts,scored?percent(alerts/scored)+' of scored sessions':'No scored sessions','Alert'],['Normal',normal,'Within personal threshold','Normal'],['Unscored',na,'Outside model coverage','Unscored']];
 for(const [name,v,note,kind] of cards){
   const b=btn('',()=>explore('',kind),'kpi');b.dataset.verdict=kind;
   b.append(el('div','label',name),el('strong',kind,number(v)),el('small','',note));$('kpis').append(b)
 }
 const users=[...new Set(data.map(x=>x.user))].sort();text('accounts',users.length+' accounts');
 const groups=users.map(u=>data.filter(r=>r.user===u));
 const max=groups.reduce((m,g)=>Math.max(m,g.length),0);
 for(const g of groups){
   const u=g[0].user;const [a,n,h]=counts(g);$('account').add(new Option(u,u));
   let d=el('div','bar');d.append(btn(u,()=>explore(u)),segments([['Normal',n],['Alert',a],['Unscored',h]],max),el('label','note',a+' alerts / '+g.length));$('bars').append(d)
 }
 if(!users.length)$('bars').append(el('p','empty','No activity to display'));
 const box=$('performance'),m=report.metrics;
 if(m&&m.n){
   box.append(spread(el('h2','','Detection results'),tag(number(m.n)+' labeled')),stats([['Recall',percent(m.recall)],['False positive rate',percent(m.fpr)],['Precision',percent(m.precision)],['Balanced accuracy',percent(m.balanced_accuracy)]]));
   const info=el('div','summary');info.textContent=number(m.tp)+' detected · '+number(m.fn)+' missed · '+number(m.fp)+' false flags · '+number(m.tn)+' cleared';
   box.append(info,el('p','note','Measures use labeled, scored sessions. Scripted changes represent controlled tasks.'));
 }else{
   box.append(el('h2','','Scoring coverage'),stats([['Scored',data.length?percent(scored/data.length):'—'],['Unscored',number(na)],['Alerts',number(alerts)],['Within threshold',number(normal)]]),el('p','note','Accuracy metrics require ground truth. Review the session evidence to assess each alert.'));
 }
 const top=data.filter(x=>x.verdict==='Alert').sort(highest).slice(0,5);
 $('top').append(top.length?table([['Account'],['Time'],['SSH','optional'],['Score'],['Limit','num']],top.map(r=>rowFor(r,true))):el('div','empty','No sessions above threshold'));
 const tr=report.training;
 text('fit',number(tr.train_n)+' normal training sessions · '+number(tr.cal_n)+' calibration sessions');
 $('profiles').append(table([['Account'],['Train','num'],['Cal.','num'],['Cal. flags','num'],['Threshold','num']],Object.entries(tr.accounts).sort().map(([u,z])=>({cells:[u,number(z.train_n),number(z.cal_n),number(z.cal_flags),decimal(z.threshold)]}))));
 const notes=quality.issues||[],warning=!!(notes.length||quality.rejected);
 if(warning){$('quality-note').hidden=false;text('quality-note',number(quality.rejected)+' rejected · '+(notes.join(' · ')||'See the run log for details.'))}
 text('quality',warning?'Review required':'No reported issues');
 for(const [k,v] of [['Auth records',quality.auth],['Executed commands',quality.commands],['File events',quality.files],['Accepted sessions',quality.sessions],['Rejected records',quality.rejected]]){
   const a=el('div');a.append(el('small','',k),el('b','',number(v)));$('flow').append(a);
 }
 text('excluded','Rejected records are excluded. Unscored sessions remain available in the explorer.');
}

function show(id){
 for(const name of ['overview','sessions','stability']){
  $(name).hidden=name!==id;$('nav-'+name).setAttribute('aria-current',String(name===id));
 }
 window.scrollTo({top:0});
}
function detail(r){
 const d=$('detail');d.replaceChildren();
 if(!r){d.append(el('h2','','Session evidence'),el('div','empty','No matching sessions. Try clearing your filters.'));return}
 d.dataset.key=r.id;
 const h=spread(el('h2','',r.user+' · SSH '+r.session),tag(r.verdict,r.verdict));
 d.append(h,el('p','summary',format(r.started_utc)+' · New York'));
 const scoreInfo=stats([['Score',isScored(r)?decimal(r.score):'—'],['Account threshold',decimal(r.threshold)],['Commands',number(r.programs.length)],['File events',number(r.file_events)]]);
 d.append(scoreInfo);
 if(isScored(r))d.append(scale(r));
 d.append(el('div','finding',r.reason||'No additional evidence reported.'));
 const [start,end]=r.window||[];
 d.append(spread(el('h3','','Command sequence'),tag(start?'Window '+start+'–'+end:'No scoring window')));
 d.append(el('p','note','Normalized operations in execution order. Highlighted weights show the strongest evidence.'));
 const steps=el('div');steps.style.margin='10px 0';
 r.programs.forEach((p,i)=>{
  const j=i+1, signal=(r.signals||[]).find(x=>x.step===j);
  const line=el('div','step'+(start<=j&&j<=end?' inwindow':'')+(signal?' signal':''));
  line.dataset.step=String(j);
  line.append(el('small','',j),el('code','',p),el('code','',r.operations[i]),el('span','weight',signal?decimal(signal.weight):''));steps.append(line)
 });
 d.append(steps);
 if(r.label||r.scenario){
    const truth=r.label==='controlled_anomaly'?'Planned change':r.label==='normal'?'Planned normal task':'No label';
    d.append(el('p','summary',[truth,r.scenario].filter(Boolean).join(' · ')));
 }
 d.append(el('small','mono','Record '+r.id));
}
const pageSize=10;
let filtered=[],selected=null,page=0;
function choose(key){selected=key;renderRows()}
function renderRows(){
 const rows=filtered.slice(page*pageSize,(page+1)*pageSize);
 if(!rows.some(x=>x.id===selected))selected=rows.length?rows[0].id:null;
 text('matches',number(filtered.length)+' / '+number(data.length));
 const panel=$('rows');
 panel.replaceChildren(rows.length?table([['Account'],['Time','optional'],['SSH'],['Score'],['Decision']],rows.map(r=>rowFor(r))):el('div','empty','No sessions match these filters.'));
 $('prev').disabled=page===0;$('next').disabled=(page+1)*pageSize>=filtered.length;
 text('range',rows.length?'Rows '+(page*pageSize+1)+'–'+(page*pageSize+rows.length)+' of '+filtered.length:'No results');
 detail(rows.find(x=>x.id===selected));
}
function filter(id=null){
 const who=$('account').value,decision=$('verdict').value,q=$('query').value.trim().toLowerCase();
 const recent=(a,b)=>Date.parse(b.started_utc)-Date.parse(a.started_utc),old=(a,b)=>-recent(a,b);
 const order={recent,old,margin:highest,score:(a,b)=>(b.score??-Infinity)-(a.score??-Infinity)||recent(a,b)}[$('order').value];
 filtered=data.filter(r=>(!who||r.user===who)&&(!decision||r.verdict===decision)&&(!q||[r.id,r.session,r.user,...r.programs,...r.operations].join(' ').toLowerCase().includes(q))).sort(order);
 page=Math.max(0,Math.floor(filtered.findIndex(x=>x.id===id)/pageSize));selected=id;renderRows();
}
function explore(who='',decision='',id=null){
 $('account').value=who;$('query').value='';$('verdict').value=decision;$('order').value='margin';
 show('sessions');filter(id);
}
for(const name of ['overview','sessions'])$('nav-'+name).onclick=()=>show(name);
if(report.metrics)$('nav-stability').onclick=()=>{window.location.href='acceptance.html'};
else $('nav-stability').hidden=true;
$('open-all').onclick=()=>explore();$('all-alerts').onclick=()=>explore('','Alert');
$('back').onclick=()=>show('overview');$('clear').onclick=()=>explore();
$('query').oninput=()=>filter();
for(const name of ['account','verdict','order'])$(name).onchange=()=>filter();
$('prev').onclick=()=>{if(page){page--;renderRows()}};
$('next').onclick=()=>{if((page+1)*pageSize<filtered.length){page++;renderRows()}};
summary();filter();
</script></body></html>"""
