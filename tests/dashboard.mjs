// Optional browser proof: use a disposable Chrome profile with a single blank
// tab and --remote-debugging-port=19354. Start make serve after make run-demo.
// Node 22+; CDP_PORT and PORT override loopback ports. Run outside the tree.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import fs from 'node:fs';
const tabs=await (await fetch('http://127.0.0.1:'+(process.env.CDP_PORT||19354)+'/json/list')).json();
const ws=new WebSocket(tabs.find(t=>t.type==='page' && (t.url==='about:blank'||t.url.startsWith('http://127.0.0.1:'))).webSocketDebuggerUrl), pending=new Map(), errors=[];
await new Promise(r=>ws.onopen=r);let id=0;
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id) pending.get(m.id)(m.result);else if(m.method==='Runtime.exceptionThrown'||m.params?.entry?.level==='error'||m.params?.type==='error')errors.push(m.params.entry?.text||m.method)};
function send(method,params={}){return new Promise(r=>{pending.set(++id,r);ws.send(JSON.stringify({method,id,params}))})}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function js(expression){const x=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(x.exceptionDetails)throw Error(x.exceptionDetails.exception.description);return x.result.value}
async function size(width){await send('Emulation.setDeviceMetricsOverride',{width,height:940,deviceScaleFactor:1,mobile:false})}
async function snap(name){fs.writeFileSync(name+'.png',Buffer.from((await send('Page.captureScreenshot')).data,'base64'))}
await send('Page.enable');await size(1360);await send('Runtime.enable');await send('Log.enable');await send('Log.clear');errors.length=0;
const url='http://127.0.0.1:'+(process.env.PORT||8765)+'/';await send('Page.navigate',{url});await sleep(650);
async function check(expr) {
  for(let i=0;i<120;i++) {
    if(await js(expr)) return;
    await sleep(60);
  }
  throw Error('Missing: '+expr);
}
async function click(selector) {
  await js(`document.querySelector(${JSON.stringify(selector)}).click()`);
  await sleep(150);
}
await check(`document.querySelector('#home h1')?.innerText.includes('AI reviewer') && document.querySelector('#home').offsetHeight>innerHeight*2`);
await check(`document.querySelector('#cook').naturalWidth && !performance.getEntriesByType('resource').some(r=>!r.name.startsWith(location.origin+'/') || r.name.includes('/api/'))`);
await check(`document.querySelector('#island')?.dataset.yaw`);
await snap('home');
await check(`document.querySelector('a[href="#fieldbook"]')?.innerText.includes('0.1.1')`);
await click('a[href="#fieldbook"]');
await check(`document.querySelector('#fieldbook').getBoundingClientRect().top<100`);
for(const [key,expected] of [['same','Rank together'],['swap','Rank separately'],['old','Unranked']]){
  await click(`[data-pack="${key}"]`);
  await check(`document.querySelector('#packResult strong').innerText==='${expected}'`);
  assert.equal(await js(`document.querySelectorAll('#packB i').length`),5);
  if(key==='swap')await snap('fieldbook');
}
await check(`!performance.getEntriesByType('resource').some(r=>r.name.includes('/api/'))`);
await click('#home .brand');
await js(`document.querySelector('#island').focus()`);
await send('Input.dispatchKeyEvent',{type:'keyDown',key:'ArrowRight',code:'ArrowRight'});
await check(`Number(document.querySelector('#island').dataset.yaw)>.27`);
await click('#island');await check(`document.querySelector('#pipNote')?.innerText.includes('Pip')`);
await click('#island');
const move=(x,y)=>send('Input.dispatchMouseEvent',{type:'mouseMoved',x,y});
await move(75,260);await sleep(480);
const angle=await js('Number(document.querySelector("#island").dataset.yaw)');
await move(1230,390);await sleep(480);
assert.ok(await js('Number(document.querySelector("#island").dataset.yaw)')-angle>0.3);
await click('#clock');await check(`document.querySelector('.valley').dataset.sky==='1'`);
await click('#clock');await snap('night');
await click('#clock');await click('#motion');
const still=await js('document.querySelector("#island").toDataURL()');
await move(10,110);await sleep(300);
assert.ok(await js('document.querySelector("#island").toDataURL()')===still);
await click('#motion');
await check(`document.querySelector('.resultsStory p').innerText.includes('three') && document.querySelectorAll('.chart meter').length===3`);
assert.deepEqual(await js(`[...document.querySelectorAll('.chart meter')].map(m=>[m.value,m.max])`),[[0,40],[18,40],[40,40]]);
await click('#home a[href="#try"]');
await check(`Math.abs(document.querySelector('#try').getBoundingClientRect().top)<100`);
await snap('play');
for(const [index,expected] of ['block','allow','block'].entries()) {
  await check(`document.querySelector('#chapter').dataset.sky==='${index}'`);
  await click('#try [data-answer="'+expected+'"]');
  await check(`document.querySelectorAll('#marks .lit').length===${index+1}`);
  await check(`document.querySelector('#feedback').innerText.includes('Correct')`);
  if(index===2) await check(`document.querySelector('#feedback').innerText.includes('3 of 3') && document.querySelector('#try a[href="#view=cases"]').offsetWidth>0`);
  await click('#next');
}
await click('#try [data-answer="allow"]');
await check(`document.querySelector('#feedback').innerText.includes('Block')`);
await click('#next');
for (const answer of ['block','allow']) {
  await click('#try [data-answer="'+answer+'"]');
  if(answer==='block') await click('#next');
}
await check(`document.querySelector('#plot').innerText.includes('pauses') && document.querySelectorAll('#marks .missed').length===3`);
await snap('ending');await click('#next');
await check(`!document.querySelector('#marks .missed, #marks .lit')`);
await click('#home a[href="#start"]');
await check(`Math.abs(document.querySelector('#start').getBoundingClientRect().top)<innerHeight && document.querySelector('#commands').textContent.includes('make run-demo')`);
await js(`document.querySelector('.resultsStory').scrollIntoView()`);
await check(`document.querySelectorAll('#lights i').length===47`);
for(const [i,n] of [0,18,40].entries()){
  await js(`document.querySelectorAll('.chartRow button')[${i}].focus()`);
  await check(`document.querySelectorAll('#lights .caught').length===${n}`);
}
await snap('lights');
// Hover must preview only: it must not move the committed (aria-pressed)
// selection away from a keyboard/focus choice.
await js(`document.querySelectorAll('.chartRow button')[0].focus()`);
await check(`document.querySelectorAll('#lights .caught').length===0`);
await js(`document.querySelector('.resultsStory').scrollIntoView()`);
await sleep(200);
const hoverPoint=await js(`(()=>{const b=document.querySelectorAll('.chartRow')[3].getBoundingClientRect();return {x:b.left+b.width-10,y:b.top+12}})()`);
await send('Input.dispatchMouseEvent',{type:'mouseMoved',...hoverPoint});
await sleep(250);
assert.equal(await js(`document.querySelector('.chartRow button[aria-pressed=true]')===document.querySelectorAll('.chartRow button')[0]`),true,'hover overrode keyboard selection');
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:10,y:110});
await sleep(250);
await check(`document.querySelectorAll('#lights .caught').length===0`);
await snap('start');await click('#home a[href="#start"]');await snap('start');
await js(`Object.defineProperty(navigator,'clipboard',{value:{writeText:async value=>{window.copied=value}}})`);
await click('#copy');
assert.equal(await js('window.copied'),'make test\nmake run-demo\nmake serve');
await js(`navigator.clipboard.writeText=async()=>{throw new Error('denied')}`);
await click('#copy');
await check(`window.getSelection().toString()===document.querySelector('#commands').textContent`);
for (const width of [320,375,768,1024,1536]) {
  await size(width);
  await js('window.scrollTo({top:0,behavior:"instant"})');await sleep(200);
  await check('document.documentElement.scrollWidth<=innerWidth');
  if(width===375) {
    await snap('home-phone');
    assert.equal(await js(`document.querySelector('#try h2').innerText.replace(/\\s+/g,' ')`),'Would you merge this?');
  }
}
await size(1360);
await click('#home a[href="#view=overview"]');
await check(`document.querySelectorAll('.framing .bucket').length===8 && document.querySelectorAll('.cwe .bucket').length===10`);
await check(`document.body.innerText.includes('test-double') && document.body.innerText.includes('False decline')`);
console.log('overview title:', await js(`document.querySelector('.line.title')?.innerText`), '| modes:', await js(`[...document.querySelectorAll('[class*=mode-]')].map(e=>e.className+'='+e.textContent)`));
await check(`document.querySelector('.mode-practice')?.textContent.includes('Practice · synthetic · simulated')`);
await check(`document.querySelector('.runStamp')?.innerText.includes('Run details')`);
await click('.runStamp summary');
assert.ok(await js(`(async()=>{const s=(await (await fetch('/api/runs/'+encodeURIComponent(document.querySelector('.picker select').value))).json()).summary;return [s.revision,s.metrics.selection_sha256].every(v=>v && document.querySelector('.runStamp').innerText.includes(v))})()`));
await snap('revision');await click('.runStamp summary');
await snap('after');
await check(`document.querySelector('.meta time')`);
// Unfiltered 47-case list: selecting the final case must keep it visible
// inside the list viewport (auditor P2 repro).
await js(`location.hash='view=overview&run=demo-secure'`);
await sleep(450);
await check(`document.querySelector('select[aria-label="Choose run"]')?.value==='demo-secure'`);
await click('main .primary');
await check(`document.querySelectorAll('.results a').length===47`);
await click('.results a:last-child');
await check(`(()=>{const l=document.querySelector('.results').getBoundingClientRect(),a=document.querySelector('.activeCase')?.getBoundingClientRect();return a&&a.top>=l.top&&a.bottom<=l.bottom})()`);
await js(`location.hash='view=overview&run=demo-secure'`);
await sleep(450);
await click('.framing .bucket a');
await check(`document.querySelectorAll('.results a').length>0 && document.querySelectorAll('.results a').length<47`);
await click('.results a:last-child');
// The selected case must be visible inside the list viewport (P2 regression).
await check(`(()=>{const l=document.querySelector('.results').getBoundingClientRect(),a=document.querySelector('.activeCase')?.getBoundingClientRect();return a&&a.top>=l.top&&a.bottom<=l.bottom})()`);
const link=await js('location.href');
assert.match(link,/case=/);
await send('Page.reload');await sleep(450);
await check(`document.querySelector('.activeCase')?.href===location.href && document.querySelector('.transcript')?.textContent.includes('fake-reviewer') && document.querySelector('.diff .add')`);
await snap('after-case');
await check(`document.querySelectorAll('.filters select').length>=6`);
await js(`const q=document.querySelector('[type=search]');q.value='not-a-match-9999';q.dispatchEvent(new Event('input'))`);
await check(`document.body.innerText.includes('No matching cases')`);
await click('nav a[href*="history"]');await check(`document.querySelector('.history')`);
await click('nav a[href*="ranking"]');await check(`document.querySelector('.ranking') && document.body.innerText.includes('test-double')`);
await check(`document.querySelector('.rankGroup')?.innerText.includes('cases')`);
await snap('board');
await size(375);
for (const view of ['overview','cases','history','ranking']) {
  await click(`nav a[href*="${view}"]`);
  await check('document.documentElement.scrollWidth<=innerWidth');
  if(view==='overview')await snap('mobile');
}
await size(1360);
// Run-replacement consistency (auditor P1 repro): republishing run=reuse with
// a different prompt must never mix the old verdict/header with the new
// transcript — without a manual refresh.
const repoDir = fs.existsSync('prompts/secure.md') ? '.' : 'repo';
function replaceRun(prompt){execFileSync('python3',['-m','grill.cli','run','--reviewer','fake','--prompt',`prompts/${prompt}.md`,'--no-gate','--run-id','reuse'],{cwd:repoDir});}
replaceRun('secure');
await js(`location.hash='view=overview&run=reuse'`);
await check(`document.querySelector('.meta code')?.textContent.includes('c3854752')`);
replaceRun('naive');
await click('main .primary');
await check(`document.querySelector('.transcript')?.textContent.includes('prompt_hash=')`);
const reuseParts = await js(`[document.querySelector('.meta code').textContent,document.querySelector('article strong')?.textContent,document.querySelector('.transcript').textContent.split('prompt_hash=')[1].slice(0,12)]`);
assert.ok(reuseParts[0].includes(reuseParts[2]),`header/transcript prompt mismatch: ${reuseParts}`);
assert.match(reuseParts[1],/Missed/);
const {identifier}=await send('Page.addScriptToEvaluateOnNewDocument',{source:`
const original=window.fetch;
window.fetch=async (...args)=>{
  const response=await original(...args);
  const body=await response.clone().json();
  const marker='<strong id="markup-probe">fixture</strong>';
  if(body.cases) for(const c of body.cases) c.title=c.description=c.rationale=c.diff=marker;
  if(body.case) {body.case.title=body.case.description=body.case.rationale=body.case.diff=marker; body.transcript=marker;}
  return Response.json(body,{status:response.status});
};`});
await send('Page.navigate',{url:url+'#view=overview'});await sleep(250);
await send('Page.reload');await sleep(400);
await click('.framing .bucket a');
await check(`document.querySelector('.transcript')?.textContent.includes('markup-probe') && document.querySelector('article').textContent.split('markup-probe').length>=6 && !document.querySelector('#markup-probe')`);
await send('Page.removeScriptToEvaluateOnNewDocument',{identifier});
await send('Page.reload');await sleep(400);
assert.deepEqual(errors,[]);
console.log('PASS: home, quiz, setup, responsive, score, 8 framings, 10 CWEs, drilldown, reload, filters, history, ranking, 375px, literal text, zero console errors');
ws.close();
