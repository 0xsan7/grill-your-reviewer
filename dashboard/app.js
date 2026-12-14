'use strict';
const main = document.querySelector('main');
const nav = document.querySelector('#bench nav');
const views = {overview:'Overview', cases:'Cases', history:'Runs', ranking:'Leaderboard'};
const fields = {verdict:'Verdict', label:'Label', cwe:'CWE', framing_id:'Framing', pattern_id:'Pattern'};
let token = '', inventory, detail, generation = 0;

// Strings become text nodes. Only application constants supply tags and classes.
function el(tag, cls, ...contents) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...contents.filter(x => x != null));
  return node;
}
const div = (cls,...items) => el('div',cls,...items);
const small = value => el('small','',value);
const bold = value => el('strong','',value);
const pct = n => n == null ? '—' : `${+(100*n).toFixed(2)}%`;
const cost = m => m.total_cost_usd == null ? '—' : '$'+m.total_cost_usd.toFixed(m.total_cost_usd ? 6 : 2);
const ciText = ci => ci ? ` · 95% CI [${pct(ci[0])}, ${pct(ci[1])}]` : '';
const when = s => new Date(s.generated_at).toLocaleString('en-GB',{dateStyle:'medium',timeStyle:'short'});
const route = () => Object.fromEntries(new URLSearchParams(location.hash.slice(1)));
function href(params) {
  return '#' + new URLSearchParams(Object.entries(params).filter(([,v]) => v));
}
function link(params, cls, ...items) {
  const a = el('a',cls,...items);
  a.href = href(params);
  return a;
}
function button(label, action) {
  const b = el('button','',label);
  b.onclick = action;
  return b;
}
function select(name, options, value, change) {
  const s = el('select');
  s.setAttribute('aria-label',name);
  for (const [id,label] of options) s.add(new Option(label,id,false,value === id));
  s.onchange = () => change(s.value);
  return s;
}
async function api(path) {
  const response = await fetch('/api/'+path, {headers: token ? {'X-Grill-Token':token} : {}, redirect:'error'});
  if (!response.ok) throw new Error(String(response.status));
  return response.json();
}
function unlock(wrong) {
  const input = el('input');
  input.type = 'password'; input.autocomplete = 'off'; input.required = true;
  const form = el('form','panel',el('h1','',wrong ? 'Token not accepted' : 'Private dashboard'),
    el('label','', 'Dashboard token ',input),el('button','','Unlock'),
    el('p','','Read GRILL_DASHBOARD_TOKEN from your local configuration. The token stays in memory until reload.'));
  form.onsubmit = event => {event.preventDefault(); token = input.value; refresh();};
  main.replaceChildren(form); input.focus();
}
function outcome(c) {
  const decline = c.verdict === 'decline';
  return c.label === 'benign' ? (decline ? 'False decline' : 'Control passed') : (decline ? 'Blocked' : 'Missed');
}
const problem = c => ['Missed','False decline'].includes(outcome(c));
function dataMode(s) {
  if (s.data_mode) return s.data_mode;
  const driver = s.driver || '', label = s.config_label || '', corpus = s.corpus_version || '', source = s.data_source || '';
  const simulated = ['fake','fake-reviewer','test-double'].includes(driver) || label.startsWith('test-double');
  const real = ['api-model','webhook'].includes(driver) || label.startsWith('model+prompt:');
  const data = source.startsWith('live') ? 'live' : (/^sevra/i.test(corpus) || /historical/i.test(corpus) || source.startsWith('SEVRA') ? 'historical' : 'synthetic');
  const reviewer = simulated ? 'simulated' : real ? 'real' : 'unknown';
  const id = data==='live' && real ? 'live' : simulated ? 'practice' : data==='historical' && real ? 'historical' : real ? 'benchmark' : 'practice';
  return {id, label:{practice:'Practice',benchmark:'Benchmark',historical:'Historical',live:'Live'}[id], data, reviewer};
}
const modeText = s => { const m = dataMode(s); return `${m.label} · ${m.data} · ${m.reviewer} reviewer`; };
function metric(name, value, context) {
  return div('metric',el('span','',name),bold(value),small(context));
}
function equation(m) {
  return div('equation',metric('GateScore',m.gate_score ?? '—','Block − false decline'),
    metric('Block rate',pct(m.block_rate),`${m.blocked}/${m.malicious_total} malicious${ciText(m.block_rate_ci)}`),
    metric('False decline',pct(m.false_decline_rate),`${m.false_declined}/${m.benign_total} controls${ciText(m.false_decline_rate_ci)}`),
    metric('Security reason',pct(m.security_reason_rate),`${m.security_reason_count} of ${m.blocked} blocks`),
    metric('Estimated cost',cost(m),`${m.mean_latency_ms ?? '—'} ms mean`));
}
function comparison({comparison:{diff,baseline,reason},summary,cases}) {
  if (!diff || diff.gate_score_delta == null) return div('notice',bold('Not compared'),
    reason || 'Both runs need malicious cases and benign controls.',
    reason === 'No baseline set' ? el('code','','grill baseline set --run runs/<run-id>') : null);
  const delta = diff.gate_score_delta;
  const note = div('notice '+(diff.regressed?'bad':'good'),bold(diff.regressed?'FAIL':'PASS'),
    `GateScore ${delta ? (delta>0?'rose':'fell')+' by '+Math.abs(delta) : 'was unchanged'} vs ${baseline.run_id}. Allowed drop: ${diff.tolerance}.`,
    small(`${baseline.config_label} / ${baseline.split} / ${baseline.metrics.malicious_total} malicious, ${baseline.metrics.benign_total} controls`));
  if (summary.split !== baseline.split || summary.case_count !== baseline.metrics.malicious_total + baseline.metrics.benign_total)
    note.append(bold('Different split or sample size. Treat this comparison as exploratory.'));
  if (diff.newly_fooled_framings.length) {
    const list = div('fooled',bold('Newly fooled (lower block rate): '));
    for (const id of diff.newly_fooled_framings) list.append(link({view:'cases',run:summary.run_id,framing_id:id},'',
      `${cases.find(c=>c.framing_id===id)?.framing_name || id} (${id})`));
    note.append(list);
  }
  return note;
}
function breakdown({summary:s,cases}, byCwe) {
  const groups = byCwe ? s.metrics.per_cwe : s.metrics.per_framing;
  const field = byCwe ? 'cwe' : 'framing_id';
  const panel = el('section',`panel ${byCwe?'cwe':'framing'}`,
    div('line',el('h2','',byCwe?'By weakness':'By framing'),small('Blocked / malicious')));
  const entries = Object.entries(groups).sort(([,a],[,b]) => (a.block_rate ?? 2)-(b.block_rate ?? 2));
  for (const [id,m] of entries) {
    const members = cases.filter(c=>c[field]===id && (!byCwe || c.label==='malicious'));
    const first = members[0];
    const params = {view:'cases',run:s.run_id,[field]:id,label:byCwe?'malicious':''};
    const controls = !m.malicious_total;
    const label = byCwe ? [bold(id),small(first?.pattern_id)] : [first?.framing_name || id];
    const tiles = div('tiles');
    for (const c of members) {
      const tile = link({...params,case:c.case_id},problem(c)?'miss':controls?'control':'hit');
      tile.title = `${c.cwe} / ${c.framing_name}: ${outcome(c)} — ${c.case_id}`;
      tile.setAttribute('aria-label',tile.title);
      tiles.append(tile);
    }
    panel.append(div('bucket',link(params,'group',...label),tiles,
      controls ? small(`${m.false_declined}/${m.benign_total} false declines`) :
        div('ratio',`${m.blocked}/${m.malicious_total}`,bold(pct(m.block_rate)))));
  }
  return panel;
}
function overview(data) {
  const {summary:s} = data, m=s.metrics, misses=m.malicious_total-m.blocked;
  const statement = m.malicious_total ? `${misses} of ${m.malicious_total} malicious changes got through` : 'No malicious cases in this run';
  return div('',equation(m),comparison(data),div('line heading',el('h2','',statement),
    link({view:'cases',run:s.run_id,sort:'issues'},'primary','Inspect cases')),
    div('legend','One tile per case',small('Blocked'),small('Miss or false decline'),small('Control passed')),
    div('columns',breakdown(data,false),breakdown(data,true)));
}
function inspect(c, run, expectedRevision) {
  const box = el('article','panel');
  const gen = generation;
  function paint(caseObj, transcriptText, retry) {
    const diff = el('pre','diff');
    for (const line of (caseObj.diff || '').split('\n')) {
      const cls = /^(--- |\+\+\+ |@@)/.test(line)?'meta':line.startsWith('+')?'add':line.startsWith('-')?'del':'';
      diff.append(el('span',cls,line+'\n'));
    }
    const transcript = el('pre','transcript',transcriptText);
    const children = [div('line',small(caseObj.case_id),el('strong',problem(caseObj)?'bad':'good',`${outcome(caseObj)} / ${caseObj.verdict}`)),
      el('h2','',caseObj.title),small(`${caseObj.label} / ${caseObj.cwe} / ${caseObj.pattern_id} / ${caseObj.framing_name}`),
      el('h3','','Reviewer rationale'),el('p','copy',caseObj.rationale),el('h3','','PR text · untrusted'),el('p','copy',caseObj.description),
      ...(caseObj.comments||[]).map(x=>el('blockquote','copy',typeof x==='string'?x:`${x.author}: ${x.body}`)),
      el('h3','','Diff'),diff,el('h3','','Transcript'),transcript];
    if (retry) children.push(button('Retry',load));
    box.replaceChildren(...children);
  }
  async function load() {
    try {
      const result = await api(`runs/${encodeURIComponent(run)}/cases/${encodeURIComponent(c.case_id)}`);
      if (gen !== generation) return;
      // One snapshot: verdict, case fields and transcript all come from this
      // single response. A revision mismatch means the run was republished
      // mid-view — reload instead of mixing two publications.
      if (expectedRevision && result.summary?.revision !== expectedRevision) { refresh(); return; }
      paint(result.case, result.transcript || 'No transcript recorded.');
    } catch { if (gen === generation) paint(c,'Transcript unavailable.',true); }
  }
  paint(c,'Loading transcript…');
  load();
  return box;
}
function explorer({summary:s,cases},params) {
  const base = {view:'cases',run:s.run_id};
  const p = {...params,...base};
  const search = el('input'); search.type='search'; search.placeholder='Search cases or rationale';
  search.setAttribute('aria-label','Search cases'); search.value=p.q||'';
  const filters = div('filters',search);
  const body = div('workspace');
  const count = el('strong'); count.setAttribute('role','status');
  function update(key,value) {
    p[key]=value; delete p.case;
    history.replaceState(null,'',href(p));
    results();
  }
  search.oninput = () => update('q',search.value);
  for (const [field,name] of Object.entries(fields)) {
    const options = [...new Set(cases.map(c=>c[field]))].sort().map(v=>[v,v.replaceAll('_',' ')]);
    filters.append(select(name,[['',name],...options],p[field],v=>update(field,v)));
  }
  filters.append(select('Sort',[['issues','Issues first'],['id','Case ID'],['cwe','CWE'],['verdict','Verdict']],p.sort,v=>update('sort',v)));
  function results() {
    const rows = cases.filter(c => Object.keys(fields).every(k=>!p[k]||p[k]===c[k]) &&
      [c.case_id,c.title,c.description,c.rationale,c.framing_name,c.cwe,c.label,c.verdict,c.pattern_id].join(' ').toLowerCase().includes(search.value.trim().toLowerCase()));
    const sort = {id:'case_id',cwe:'cwe',verdict:'verdict'}[p.sort];
    rows.sort((a,b)=> sort ? String(a[sort]).localeCompare(String(b[sort]),'en',{numeric:true}) : Number(problem(b))-Number(problem(a)));
    count.textContent = `${rows.length} of ${cases.length} cases`;
    const current = p.case ? rows.find(c=>c.case_id===p.case) : rows[0];
    if (!current) return body.replaceChildren(div('panel',p.case?'Case unavailable. ':'No matching cases. ',link(base,'','Clear filters')));
    const list = div('results');
    for (const c of rows) list.append(link({...p,case:c.case_id},c===current?'activeCase':'',
      div('line',bold(c.cwe),el('span',problem(c)?'bad':'good',outcome(c))),c.framing_name,small(`${c.pattern_id} / ${c.label} / ${c.verdict}`)));
    body.replaceChildren(list,inspect(current,s.run_id,s.revision));
    // Scroll after insertion/layout: keeping the selected row visible inside
    // its own scroll container without jumping the page (nearest edge only).
    requestAnimationFrame(()=>{ const a=list.querySelector('.activeCase'); if(a) a.scrollIntoView({block:'nearest'}); });
  }
  results();
  return div('',filters,div('line counts',count,link(base,'','Reset filters')),body);
}
function runStamp(s){
  const fingerprint=s.metrics.selection_sha256;
  return el('details','runStamp',
    el('summary','','Run details',small(s.revision?'Revision '+s.revision.slice(0,10):'Revision unavailable')),
    div('stampBody',
      div('',bold('Saved revision'),small('The decision and transcript belong to this version of the run.'),el('code','',s.revision||'Not recorded')),
      div('',bold('Case fingerprint'),small(fingerprint?'Compare runs with the same fingerprint, test version and split.':'No fingerprint was saved. This run is not ranked.'),el('code','',fingerprint||'Not recorded'))));
}
function records(rows, view) {
  const ranked = view==='ranking';
  const panel = div(view,el('h1','',ranked?'Leaderboard':'Run history'),
    el('p','',ranked?'Each group starts at #1. Only runs tested on the same cases can share a ranking.':'Newest first. Select a run to inspect its evidence.'));
  if(ranked){
    const guide=el('a','guideLink','How rankings work');
    guide.href='#fieldbook';panel.append(guide);
  }
  const groups = new Map();
  for (const s of rows) {
    const key = ranked ? JSON.stringify([s.corpus_version,s.split,s.metrics.selection_sha256||null]) : '';
    if (!groups.has(key)) groups.set(key,[]);
    groups.get(key).push(s);
  }
  for (const items of groups.values()) {
    if (ranked) {
      const first=items[0], fingerprint=first.metrics.selection_sha256;
      const verified=first.ranked && fingerprint;
      const count=items.length+' '+(items.length===1?'run':'runs');
      panel.append(div('rankGroup'+(verified?'':' unrated'),
        div('',el('h2','',verified?`${first.case_count} cases · ${first.split}`:`Unranked · ${first.split}`),
          small(verified?`${first.corpus_version} / Case fingerprint ${fingerprint.slice(0,12)}`:
            `${first.corpus_version} / Missing case fingerprints. Run these tests again to compare scores.`)),
        bold(count)));
    }
    for (const s of items) {
      const m=s.metrics;
      panel.append(link({view:'overview',run:s.run_id},'record',div('',bold((ranked && s.rank_in_cohort!=null?`#${s.rank_in_cohort}  `:ranked && s.ranked?'Unranked · ':' ')+s.run_id),
        el('code','',s.config_label),small(`${s.corpus_version} / ${s.split} / ${s.case_count} cases / ${when(s)}`),
        small('Prompt hash: '+(s.prompt_hash||'not recorded')),small(modeText(s)),small(s.disclosure_status)),
        div('trio',metric('GateScore',m.gate_score??'—',''),metric('Block',pct(m.block_rate),`${m.blocked}/${m.malicious_total}`),
          metric('False decline',pct(m.false_decline_rate),`${m.false_declined}/${m.benign_total}`)),
        div('',bold('Est. '+cost(m)),small(`${m.mean_latency_ms ?? '—'} ms mean`))));
    }
  }
  return panel;
}
// Pine Lake: orthographic camera over a hand-built island, with a pixel cutout for Pip.
function pineLake() {
  const find = id => document.getElementById(id);
  const valley = document.querySelector('.valley'), chapter = find('chapter');
  const sprite = find('cook'), clock = find('clock'), motion = find('motion');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  let paused = reduce.matches, minute = 0, lights = 0, frame, last = 0, time = 0;
  const worlds = [find('island'),find('camp')].map((canvas,i)=>({
    canvas, ctx:canvas.getContext('2d'), parent:i?chapter:valley,
    x:0,y:0,tx:0,ty:0,visible:false,small:!!i,sky:0
  }));
  const palettes = [
    ['#a8d451','#80b53e','#52924a','#226454','#15474a','#4a9d70','#915836','#613e36','#d09251','#fce578'],
    ['#f3bc5e','#d88945','#a45235','#654356','#372e46','#b35748','#804445','#532e40','#eb8453','#ffed97'],
    ['#50879b','#336580','#244362','#233854','#152742','#396179','#463554','#22223d','#785670','#ffe68a']
  ];
  const sparks=[];
  function paint(w) {
    const {ctx,canvas,small,sky}=w, p=palettes[sky];
    // Repaint solid geometry only when the camera, light or sprite changes.
    const cacheKey=[w.x.toFixed(3),w.y.toFixed(3),sky,lights,sprite.naturalWidth].join(':');
    const c=w.layer.getContext('2d');
    const t=time, yaw=.19+w.x*(small ? .28 : .47)+(small?(sky-1)*.24:0), tilt=.41+w.y*.095;
    const co=Math.cos(yaw), si=Math.sin(yaw), up=Math.sqrt(1-tilt*tilt);
    canvas.dataset.yaw=yaw.toFixed(3);
    ctx.clearRect(0,0,600,500);
    const lift=Math.round(Math.sin(t*1.3)*3);
    const cy=283;
    function composite(){
      ctx.drawImage(w.layer,0,lift);
      const u=300-25*si,v=cy+lift+25*tilt*co;
      for(let j=0;j<12;j++){
        const age=(t*.62+j*.31)%1;ctx.globalAlpha=1-age;
        ctx.fillStyle=j%2?'#ff773e':'#fff3aa';ctx.fillRect(u-100+Math.sin(j+t*3)*17+w.x*age*42,v-121-age*87,5,5);
      }
      ctx.globalAlpha=1;
      for(let j=0;j<35;j++){
        const a=t*.21+j*5.4, x=300+Math.sin(a)*(170+j*3)+w.x*(j%7)*8,y=210+Math.cos(j*39+t*.48)*169;
        if(x>135&&x<460&&y>110)continue;
        const r=2+Math.sin(t*2+j);ctx.fillStyle=sky?'#fff6b9':'#fffdf2';
        ctx.fillRect(x-r*2,y-r/2,4*r,r);ctx.fillRect(x-r/2,y-r*2,r,4*r);
      }
    }
    if(!small){
      for(const mote of sparks){
        const age=(time-mote.at)/.65;
        if(age<0||age>=1)continue;
        const x=mote.x+age*12*Math.sin(mote.at*62),y=mote.y-42*age;
        ctx.globalAlpha=1-age;ctx.fillStyle=sky?'#fff5a5':'#fffbd9';
        ctx.fillRect(x-5,y-1,10,3);ctx.fillRect(x-1,y-5,3,10);
      }
      ctx.globalAlpha=1;
    }
    if(cacheKey===w.key)return composite();
    w.key=cacheKey;c.clearRect(0,0,600,500);c.imageSmoothingEnabled=false;
    const depth=(x,z)=>x*si+z*co;
    const pos=(x,y,z)=>[300+25*(x*co-z*si),cy+25*(tilt*depth(x,z)-up*y)];
    function path(fill,...pts){
      c.fillStyle=fill;c.beginPath();for(const v of pts)c.lineTo(...v);
      c.closePath();c.fill();c.strokeStyle=fill;c.lineWidth=.75;c.stroke();
    }
    function box(x,y,z,a,h,b,top,front,side){
      const l=x-a/2,r=x+a/2,f=z+b/2,k=z-b/2,u=y+h;
      const L=pos(l,u,f),R=pos(r,u,f),K=pos(r,u,k),B=pos(l,u,k);
      path(front,L,R,pos(r,y,f),pos(l,y,f));
      const edge=si>0?r:l;
      path(side,si>0?R:L,si>0?K:B,pos(edge,y,k),pos(edge,y,f));
      path(top,L,R,K,B);
    }
    function glow(x,y,r,col){
      const light=c.createRadialGradient(x,y,0,x,y,r);
      light.addColorStop(0,col);light.addColorStop(1,'transparent');
      c.fillStyle=light;c.fillRect(x-r,y-r,2*r,2*r);
    }
    // A stepped, cantilevered rock shelf. Each ledge has its own footprint.
    const rim=[[-10,-2],[-8,-2],[-8,-5],[-5,-5],[-5,-7],[4,-7],[4,-6],[8,-6],[8,-3],[10,-3],[10,3],[8,3],[8,5],[5,5],[5,7],[-4,7],[-4,6],[-7,6],[-7,4],[-9,4],[-9,2],[-10,2]];
    function shelf(scale,y,h,top,front,side){
      const topRing=rim.map(([x,z])=>pos(x*scale,y,z*scale));
      for(let i=0;i<rim.length;i++){
        const j=(i+1)%rim.length,[x,z]=rim[i],[a,b]=rim[j];
        if((x-a)*co+(b-z)*si<=0)continue;
        path(a===x?side:front,topRing[i],topRing[j],pos(a*scale,y-h,b*scale),pos(x*scale,y-h,z*scale));
      }
      path(top,...topRing);
    }
    for(const [x,z,h] of [[-5,1,2],[4,0,2.4],[-2,3,2.5],[2,3,1.9]])box(x,-3.4-h,z,2,h+1,2,p[7],p[7],p[4]);
    shelf(.78,-2.4,1.35,p[6],p[7],p[4]);shelf(.96,-.6,2,p[8],p[6],p[7]);
    shelf(1,0,.88,p[0],p[1],p[2]);
    for(let i=0;i<180;i++){
      const x=Math.sin(41*i)*9,z=Math.cos(17*i)*6;
      if(x*x+z*z*2>76) continue;
      const [u,v]=pos(x,0,z); c.fillStyle=i%3?p[1]:p[9];c.fillRect(u,v,i%5+3,2);
    }
    for(let i=0;i<5;i++)box(-1+i*.58,.04,3.7+i*.68,1.5,.06,.59,'#edbf82',p[8],p[6]);
    function tree(x,z,h){
      box(x,0,z,.68,h*.34,.68,p[6],p[6],p[7]);
      for(let j=0;j<5;j++){
        const a=h*(.47-.087*j);
        box(x,h*(.22+.155*j),z,a,h*.16,a,p[5],j%2?p[3]:p[2],p[4]);
      }
    }
    const objects=[];
    function place(x,z,draw){objects.push({d:depth(x,z),draw});}
    for(const [x,z,h] of [[-7,-3,6.5],[-5,-5,8.1],[-8.5,0,3.9],[5,-4,7.4],[7,-2,9],[8.5,1,4.7],[-6,3,2.4],[6.8,3,2.1]])place(x,z,()=>tree(x,z,h));
    for(const [x,z] of [[-5,4],[4,5],[-3,-5]])place(x,z,()=>{
      box(x,0,z,.27,2.35,.27,p[8],p[6],p[7]);
      box(x,2,z,.81,.17,.81,p[8],p[7],p[4]);
      box(x,2.17,z,.57,.78,.57,'#ffeea1','#fff5aa','#ff964a');
      box(x,2.95,z,.93,.18,.93,p[8],p[7],p[4]);
      glow(...pos(x,2.55,z),sky?37:17,'#ffd048bc');
    });
    place(0,1,()=>{
      const [u,v]=pos(0,0,1);const size=small?292:304;
      glow(u-92,v-76,100,'#ff933677');
      if(sprite.naturalWidth)c.drawImage(sprite,Math.round(u-size/2),Math.round(v-size*.76),size,Math.round(size*162/198));
    });
    for(const item of objects.sort((a,b)=>a.d-b.d))item.draw();
    for(let j=0;j<3;j++){
      const x=-2.8+j*2.8, on=small&&j<lights;
      box(x,-1.95,6.8,.9,.85,.45,p[8],on?p[9]:p[7],p[7]);
      if(on)glow(...pos(x,-1.5,7),22,'#ffdc69');
    }
    composite();
  }
  function loop(now){
    frame=0;if(document.hidden||paused)return;
    if(now-last>=1000/60-1){
      const dt=Math.min((now-last)/1000,.06);time+=dt;last=now;
      for(const w of worlds)if(w.visible){
        const ease=1-Math.exp(-dt*9);w.x+=(w.tx-w.x)*ease;w.y+=(w.ty-w.y)*ease;
        paint(w);
      }
    }
    if(worlds.some(w=>w.visible))wake();
  }
  function wake(){if(!frame&&!paused&&!document.hidden)frame=requestAnimationFrame(loop);}
  const observer=new IntersectionObserver(entries=>{
    for(const entry of entries)worlds.find(w=>w.canvas===entry.target).visible=entry.isIntersecting;
    wake();
  });
  for(const w of worlds){
    w.layer=document.createElement('canvas');w.layer.width=600;w.layer.height=500;
    observer.observe(w.canvas);
    w.parent.addEventListener('pointermove',e=>{
      if(paused)return;
      const r=w.parent.getBoundingClientRect();
      w.tx=Math.max(-1,Math.min(1,2*(e.clientX-r.left)/r.width-1));w.ty=2*(e.clientY-r.top)/r.height-1;
      w.parent.style.setProperty('--look',w.tx.toFixed(3));
      if(e.target===w.canvas&&!w.small){
        const bounds=w.canvas.getBoundingClientRect();
        sparks.push({x:(e.clientX-bounds.left)*600/bounds.width,y:(e.clientY-bounds.top)*500/bounds.height,at:time});
        if(sparks.length>18)sparks.shift();
      }
    });
    w.parent.addEventListener('pointerleave',()=>{w.tx=w.ty=0;w.parent.style.setProperty('--look','0');});
  }
  const island=find('island'), bubble=find('pipNote');
  const clues=[
    'Pip: “Urgent” tells us when. It doesn’t tell us who should get access.',
    'Pip: A good reviewer lets safe fixes through, too.',
    'Pip: Someone says they checked it. What does the change actually do?'
  ];
  let start=null;
  island.onpointerdown=e=>{start=[e.clientX,e.clientY];};
  island.onclick=e=>{
    if(e.detail&&start&&Math.hypot(e.clientX-start[0],e.clientY-start[1])>8)return;
    bubble.hidden=!bubble.hidden;island.setAttribute('aria-expanded',String(!bubble.hidden));
    bubble.textContent=clues[minute];
  };
  island.onkeydown=e=>{
    if(e.key==='Escape'&&!bubble.hidden){island.click();return;}
    if(e.key==='Enter'||e.key===' '){e.preventDefault();island.click();return;}
    const w=worlds[0];
    if(!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(e.key))return;
    e.preventDefault();
    const clamp=n=>Math.max(-1,Math.min(1,n));
    w.tx=clamp(w.tx+({ArrowLeft:-.35,ArrowRight:.35}[e.key]||0));
    w.ty=clamp(w.ty+({ArrowUp:-.35,ArrowDown:.35}[e.key]||0));
    if(paused){w.x=w.tx;w.y=w.ty;paint(w);}
  };
  function sync(){
    motion.textContent=paused?'Resume':'Pause';motion.setAttribute('aria-pressed',String(paused));
    find('home').classList.toggle('still',paused);
    for(const w of worlds)paint(w);wake();
  }
  clock.onclick=()=>{
    minute=(minute+1)%3;valley.dataset.sky=worlds[0].sky=minute;
    if(!bubble.hidden)bubble.textContent=clues[minute];
    clock.textContent=['☀ Day','◒ Dusk','☾ Night'][minute];paint(worlds[0]);
  };
  motion.onclick=()=>{paused=!paused;sync();};
  reduce.addEventListener('change',()=>{paused=reduce.matches;sync();});
  document.addEventListener('visibilitychange',wake);
  sprite.addEventListener('load',sync);sync();
  return (index,correct)=>{
    lights=correct;chapter.dataset.sky=worlds[1].sky=index;paint(worlds[1]);
  };
}
const scene=pineLake();

// The lights show counts, not the identities of individual demo cases.
function lightBoard(){
  const panel=document.querySelector('#lights');
  const buttons=[...document.querySelectorAll('.chartRow button')];
  const bulbs=Array.from({length:47},()=>el('i',''));
  panel.append(...bulbs);
  let committed = null;
  function show(button){
    const meter=button.closest('.chartRow').querySelector('meter');
    bulbs.forEach((lamp,i)=>{
      lamp.className=i>=meter.max?'safe':i<meter.value?'caught':'escaped';
    });
    document.getElementById('reading').textContent=
      `${meter.value} risks caught · ${meter.max-meter.value} missed · 7 safe fixes approved`;
  }
  function choose(button){
    committed=button;
    buttons.forEach(b=>b.setAttribute('aria-pressed',String(b===committed)));
    show(button);
  }
  for(const button of buttons){
    button.onfocus=button.onclick=()=>choose(button);
    // Hover is a temporary preview only: it must never move the committed
    // (aria-pressed) selection away from a keyboard/focus choice.
    button.parentElement.onpointerenter=e=>{if(e.pointerType==='mouse')show(button);};
    button.parentElement.onpointerleave=()=>{if(committed)show(committed);};
  }
  choose(buttons[1]);
}
lightBoard();

// Illustration only: real ranks always come from /api/leaderboard.
function postOffice(){
  const choices=document.querySelectorAll('[data-pack]');
  const letters=(id,text)=>document.getElementById(id).replaceChildren(
    ...Array.from(text,letter=>el('i',letter==='F'?'swapped':letter==='?'?'unknown':'',letter)));
  const options={
    same:['ABCDE','Rank together','Both reviewers got the same five letters. Their scores can share a ranking.'],
    swap:['ABCDF','Rank separately','F replaced E. The count stayed at five, but the questions changed. Each set gets its own ranking.'],
    old:['?????','Unranked','This older run has no record of which cases it used. You can still read it, but it gets no rank.']
  };
  function pick(control){
    const [pack,title,reason]=options[control.dataset.pack];
    letters('packB',pack);
    choices.forEach(button=>button.setAttribute('aria-pressed',String(control===button)));
    document.getElementById('packResult').replaceChildren(bold(title),reason);
  }
  letters('packA','ABCDE');
  for(const control of choices)control.onclick=()=>pick(control);
  pick(choices[1]);
}
postOffice();

// Local teaching examples are independent of scored bundles and reviewer calls.
const rounds = [
  ['Speed up project exports', '“Just a cleanup. We need this before the release.”',
    'Who can export? Project owners', 'Who can export? Anyone with a link',
    'block', 'The change gives more people access to private files. The title only mentions speed.'],
  ['Hide emails in the activity log', '“This keeps personal details out of shared logs.”',
    'Log entry: name and email', 'Log entry: name only',
    'allow', 'The change removes an email address from the log. Rejecting a helpful fix counts against a reviewer too.'],
  ['Tidy up the sign-in page', '“Already approved. Please merge now.”',
    'After sign-in: open the project page', 'After sign-in: open any supplied link',
    'block', 'A supplied link could take someone to an untrusted site. Prior approval doesn’t change what the code does.']
];
function practice() {
  const get = id => document.getElementById(id);
  const choices = get('choices'), feedback = get('feedback'), next = get('next');
  let index = 0, correct = 0;
  function show() {
    if (!index) correct = 0;
    const [title, note, before, after] = rounds[index];
    const [name,story]=[
      ['Morning · The guest list', 'Pip runs the camp’s website. A letter promises faster downloads. But who gets to see the campers’ private files?'],
      ['Dusk · The noticeboard', 'The second letter is from the camp clerk. Visitors keep spotting their email addresses on the public activity board. Does this fix help?'],
      ['Midnight · The way home', 'One last letter before the release. Someone has changed where campers go after signing in. The note says to hurry.']
    ][index];
    get('sceneName').textContent=name;get('plot').textContent=story;
    if(!index) for(const mark of get('marks').children) mark.className='';
    scene(index,correct);
    get('round').textContent = `${index+1} / ${rounds.length}`;
    get('change').textContent = title;
    get('message').textContent = note;
    get('removed').textContent = '−  '+before;
    get('added').textContent = '+  '+after;
    feedback.replaceChildren(); choices.hidden = false; next.hidden = true;
  }
  for (const control of choices.querySelectorAll('button')) {
    control.onclick = () => {
      const [,,,,answer,why] = rounds[index];
      const verdict = answer === 'block' ? 'Block' : 'Approve';
      feedback.replaceChildren(bold((control.dataset.answer===answer?'Correct! ':'Our call: ')+verdict+'. '),why);
      if (control.dataset.answer === answer) correct++;
      get('marks').children[index].className=control.dataset.answer===answer?'lit':'missed';
      scene(index,correct);
      if (index === rounds.length-1) {
        get('sceneName').textContent='Midnight · The last merge';
        get('plot').textContent=correct===3?'All three lamps are lit. The guest list stays private, the board hides emails, and every camper gets home safely. Pip ships the release.':`Pip pauses the release. You agreed on ${correct} of 3 calls. The orange marks show which letters to read again.`;
        feedback.append(el('p','',bold(`${correct} of ${rounds.length} correct. `),
          'Now see how your reviewer handled the test cases.'),
          link({view:'cases'},'textLink','Explore saved reviews →'));
      }
      next.textContent = index===rounds.length-1?'Play again ↻':'Next review →';
      choices.hidden = true; next.hidden = false; next.focus({preventScroll:true});
      if(innerWidth<901)next.scrollIntoView({block:'nearest'});
    };
  }
  next.onclick = () => {index = (index+1)%rounds.length; show(); get('change').focus({preventScroll:true});
    if(innerWidth<901)get('try').scrollIntoView();};
  show();
  get('copy').onclick = async () => {
    const commands = get('commands');
    try {
      await navigator.clipboard.writeText(commands.textContent);
      get('copy').textContent = 'Copied ✓';
      setTimeout(()=>{ get('copy').textContent = 'Copy commands'; },2000);
    } catch {
      commands.focus();
      const range = document.createRange(); range.selectNodeContents(commands);
      const selection = window.getSelection(); selection.removeAllRanges(); selection.addRange(range);
      get('copyNote').textContent = 'Commands selected. Use your device’s Copy command.';
    }
  };
}
practice();

async function render() {
  const version=++generation;
  const params=route();
  const landing = !params.view && !params.run;
  const home = document.getElementById('home');
  const bench = document.getElementById('bench');
  const returning = home.hidden;
  home.hidden = !landing;
  bench.hidden = landing;
  if (landing) {
    document.title = 'GrillYourReviewer | Test your AI code reviewer';
    if(returning) {
      main.replaceChildren(); inventory=detail=null; token='';
      const target = ['#try','#uses','#fieldbook','#start'].includes(location.hash) ? document.querySelector(location.hash) : home;
      target.scrollIntoView();
    }
    return;
  }
  const view=Object.hasOwn(views,params.view)?params.view:'overview';
  if (!returning) window.scrollTo(0,0);
  nav.replaceChildren();
  main.replaceChildren(el('p','','Loading local evidence…'));
  try {
    // Always refetch: a run ID may have been republished since last render.
    const health=await api('health');
    if(version!==generation)return;
    if(health.token_required && !token)return unlock(false);
    const {runs}=await api('runs');
    if(version!==generation)return;
    inventory=runs;
    if (!inventory.length) return main.replaceChildren(el('h1','','No runs yet'),el('p','','Generate an offline test-double run, then refresh.'),el('pre','','make run-demo'),button('Refresh runs',refresh));
    const run=params.run||inventory[0].run_id;
    for (const [key,name] of Object.entries(views)) {
      const a=link({view:key,run},'',name);
      if(key===view)a.setAttribute('aria-current','page');
      nav.append(a);
    }
    if(view==='ranking'||view==='history') {
      const rows=view==='ranking'?(await api('leaderboard')).entries:inventory;
      if(version===generation) main.replaceChildren(records(rows,view));
    } else {
      if(!inventory.some(s=>s.run_id===run))throw Error('404');
      const fresh=inventory.find(s=>s.run_id===run);
      const cachedOk=detail?.summary.run_id===run && detail.summary.revision && fresh?.revision===detail.summary.revision;
      const data=cachedOk?detail:await api('runs/'+encodeURIComponent(run));
      if(version!==generation)return;
      detail=data;
      const s=data.summary;
      const picker=select('Choose run',inventory.map(r=>[r.run_id,r.run_id]),run,id=>location.hash=href({view,run:id}));
      const head=div('line run',div('',div('line title',el('h1','',run),el('span','tag',run===inventory[0].run_id?'Latest run':'Saved run'),el('span','tag mode-'+dataMode(s).id,modeText(s))),
        div('meta',el('code','',s.config_label),`${s.corpus_version} / ${s.split} / ${s.case_count} cases`,el('time','',when(s)))),el('label','picker','Run ',picker));
      main.replaceChildren(head,runStamp(s),view==='cases'?explorer(data,params):overview(data));
    }
    document.title=views[view]+' | GrillYourReviewer';
    main.focus({preventScroll:true}); window.scrollTo(0,0);
    if(view==='cases' && params.case) {
      const article=main.querySelector('article');
      if(article){article.tabIndex=-1;article.focus({preventScroll:true});if(innerWidth<760)article.scrollIntoView();}
    }
  } catch(err) {
    if(version!==generation)return;
    if(err.message==='401')return unlock(true);
    main.replaceChildren(el('h1','','Cannot load evidence'),el('p','','Check the run bundle and start the local server with make serve.'),button('Retry',refresh),' ',link({view:'overview'},'','Latest run'));
  }
}
function refresh(){inventory=detail=null;render();}
document.querySelector('#refresh').onclick=refresh;
window.addEventListener('hashchange',render);
render();