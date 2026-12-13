// Optional browser proof: use a disposable Chrome profile with a single blank
// tab and --remote-debugging-port=19354. Start make serve after make run-demo.
// Node 22+; CDP_PORT and PORT override loopback ports. Run outside the tree.
import assert from 'node:assert/strict';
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
  for(let i=0;i<40;i++) {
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
await snap('home');
await check(`document.querySelector('.resultsStory p').innerText.includes('three') && document.querySelectorAll('.chart meter').length===3`);
assert.deepEqual(await js(`[...document.querySelectorAll('.chart meter')].map(m=>[m.value,m.max])`),[[0,40],[18,40],[40,40]]);
await click('#home a[href="#try"]');
await check(`Math.abs(document.querySelector('#try').getBoundingClientRect().top)<100`);
await snap('play');
for(const [index,expected] of ['block','allow','block'].entries()) {
  await click('#try [data-answer="'+expected+'"]');
  await check(`document.querySelector('#feedback').innerText.includes('Correct')`);
  if(index===2) await check(`document.querySelector('#feedback').innerText.includes('3 of 3') && document.querySelector('#try a[href="#view=cases"]').offsetWidth>0`);
  await click('#next');
}
await click('#try [data-answer="allow"]');
await check(`document.querySelector('#feedback').innerText.includes('Block')`);
await click('#home a[href="#start"]');
await check(`Math.abs(document.querySelector('#start').getBoundingClientRect().top)<innerHeight && document.querySelector('#commands').textContent.includes('make run-demo')`);
await snap('start');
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
await snap('after');
await check(`document.querySelector('.meta time')`);
await click('.framing .bucket a');
await check(`document.querySelectorAll('.results a').length>0 && document.querySelectorAll('.results a').length<47`);
await click('.results a:last-child');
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
await size(375);
for (const view of ['overview','cases','history','ranking']) {
  await click(`nav a[href*="${view}"]`);
  await check('document.documentElement.scrollWidth<=innerWidth');
  if(view==='overview')await snap('mobile');
}
await size(1360);
const {identifier}=await send('Page.addScriptToEvaluateOnNewDocument',{source:`
const original=window.fetch;
window.fetch=async (...args)=>{
  const response=await original(...args);
  const body=await response.clone().json();
  const marker='<strong id="markup-probe">fixture</strong>';
  if(body.cases) for(const c of body.cases) c.title=c.description=c.rationale=c.diff=marker;
  if(body.case) body.transcript=marker;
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
