// Display the two stored lab decisions. Scores are never recalculated in the browser.
'use strict';
const records = [
  {session:10868,score:0.69124363986,verdict:'Normal',five:'Compute a Git object ID',nine:'Validate fields',why:'Both checks fit the learned routine. The score stays below this account’s cutoff.'},
  {session:10870,score:2.7,verdict:'Alert',five:'Read file contents',nine:'Count lines',why:'Two familiar checks are missing. The score exceeds this account’s cutoff.'}
];
const find = id => document.getElementById(id);
const buttons = document.querySelectorAll('[data-index]');
function select(index) {
  const selected = records[index];
  buttons.forEach((button,i)=>button.setAttribute('aria-pressed',String(i===index)));
  find('summary').classList.toggle('normal',index===0);
  find('value').textContent=selected.score.toFixed(4);
  find('fill').style.width=(selected.score/3*100)+'%';
  find('status').textContent=selected.verdict;
  find('five').textContent=selected.five;
  find('nine').textContent=selected.nine;
  find('explain').textContent=selected.why;
}
buttons.forEach(button=>button.addEventListener('click',()=>select(Number(button.dataset.index))));
select(1);
