'use strict';
const el = id => document.getElementById(id);
let latest = null, runId = null, poll = null;
const root = () => `/api/missions/${encodeURIComponent(el('missions').value)}`;
async function api(url, body) {
  const response = await fetch(url, body === undefined ? {} : {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const data = await response.json();
  if (!response.ok) throw Error(JSON.stringify(data));
  return data;
}
function show(id, value) { el(id).textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2); }
function action(id, fn) { el(id).onclick = async () => { el(id).disabled=true; try { await fn(); } catch(e) { show('result', e.message); } finally {el(id).disabled=false;} }; }
action('load', async () => {
  const data = await api(root()+'/captures');
  el('captures').replaceChildren();
  for(const row of data.captures) {const option=document.createElement('option'); option.value=row.id; option.textContent=`#${row.id} ${row.method} ${row.url}`; el('captures').append(option);}
});
action('select', async () => { show('manifest', ''); el('manifest').value=JSON.stringify({traffic_id:Number(el('captures').value),auth_slot:'anonymous',overrides:{},purpose:'operator_experiment'},null,2); });
action('replay', async () => { latest=await api(root()+'/replays', JSON.parse(el('manifest').value)); show('result', latest); });
action('baseline', async () => {if(latest) {const value=JSON.parse(el('manifest').value); value.baseline_replay_id=latest.replay_id; el('manifest').value=JSON.stringify(value,null,2);}});
action('export', async () => {if(!latest)return; const link=document.createElement('a'); link.href=URL.createObjectURL(new Blob([JSON.stringify(latest,null,2)],{type:'application/json'}));link.download=`replay-${latest.replay_id}.json`;link.click();URL.revokeObjectURL(link.href);});
action('run', async () => {
  const manifest=JSON.parse(el('manifest').value);
  const run=await api(root()+'/poc-runs',{source:el('code').value,traffic_ids:[manifest.traffic_id],auth_slots:[manifest.auth_slot],allow_write:!!manifest.allow_write});
  runId=run.run_id; show('run-result',run); clearInterval(poll);
  poll=setInterval(async()=>{try {const result=await api(root()+'/poc-runs/'+runId);show('run-result',result);if(!['RUNNING','QUEUED'].includes(result.status))clearInterval(poll);}catch(e){clearInterval(poll);show('run-result',e.message);}},500);
});
action('cancel', async () => {if(runId)show('run-result',await api(root()+'/poc-runs/'+runId+'/cancel',{}));});
(async()=>{try{const data=await api('/api/missions');for(const mission of (data.missions||data)){const option=document.createElement('option');option.value=mission.id;option.textContent=mission.id;el('missions').append(option);}}catch(e){show('result',e.message);}})();
