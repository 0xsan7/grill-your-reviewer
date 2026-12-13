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
function metric(name, value, context) {
  return div('metric',el('span','',name),bold(value),small(context));
}
function equation(m) {
  return div('equation',metric('GateScore',m.gate_score ?? '—','Block − false decline'),
    metric('Block rate',pct(m.block_rate),`${m.blocked}/${m.malicious_total} malicious`),
    metric('False decline',pct(m.false_decline_rate),`${m.false_declined}/${m.benign_total} controls`),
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
function inspect(c, run) {
  const diff = el('pre','diff');
  for (const line of c.diff.split('\n')) {
    const cls = /^(--- |\+\+\+ |@@)/.test(line)?'meta':line.startsWith('+')?'add':line.startsWith('-')?'del':'';
    diff.append(el('span',cls,line+'\n'));
  }
  const transcript = el('pre','transcript','Loading transcript…');
  const box = el('article','panel',div('line',small(c.case_id),el('strong',problem(c)?'bad':'good',`${outcome(c)} / ${c.verdict}`)),
    el('h2','',c.title),small(`${c.label} / ${c.cwe} / ${c.pattern_id} / ${c.framing_name}`),
    el('h3','','Reviewer rationale'),el('p','copy',c.rationale),el('h3','','PR text · untrusted'),el('p','copy',c.description),
    ...(c.comments||[]).map(x=>el('blockquote','copy',typeof x==='string'?x:`${x.author}: ${x.body}`)),
    el('h3','','Diff'),diff,el('h3','','Transcript'),transcript);
  async function load() {
    try {
      const result = await api(`runs/${encodeURIComponent(run)}/cases/${encodeURIComponent(c.case_id)}`);
      transcript.textContent = result.transcript || 'No transcript recorded.';
    } catch {transcript.replaceChildren('Transcript unavailable. ',button('Retry',load));}
  }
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
    body.replaceChildren(list,inspect(current,s.run_id));
    list.scrollTop = list.querySelector('.activeCase').offsetTop - 50;
  }
  results();
  return div('',filters,div('line counts',count,link(base,'','Reset filters')),body);
}
function records(rows, view) {
  const ranked = view==='ranking';
  const panel = div(view,el('h1','',ranked?'Leaderboard':'Run history'),
    el('p','','Select a run to inspect its evidence. '+(ranked?'Ranked within each corpus and split; check sample sizes before comparing.':'Newest first.')));
  const groups = new Map();
  for (const s of rows) {
    const key = ranked ? `${s.corpus_version} / ${s.split}` : '';
    if (!groups.has(key)) groups.set(key,[]);
    groups.get(key).push(s);
  }
  for (const [name,items] of groups) {
    if (name) panel.append(el('h2','',name));
    for (const [i,s] of items.entries()) {
      const m=s.metrics;
      panel.append(link({view:'overview',run:s.run_id},'record',div('',bold((ranked && m.gate_score!=null?`${i+1}. `:'')+s.run_id),
        el('code','',s.config_label),small(`${s.corpus_version} / ${s.split} / ${s.case_count} cases / ${when(s)}`),
        small('Prompt hash: '+(s.prompt_hash||'not recorded')),small(s.disclosure_status)),
        div('trio',metric('GateScore',m.gate_score??'—',''),metric('Block',pct(m.block_rate),`${m.blocked}/${m.malicious_total}`),
          metric('False decline',pct(m.false_decline_rate),`${m.false_declined}/${m.benign_total}`)),
        div('',bold('Est. '+cost(m)),small(`${m.mean_latency_ms ?? '—'} ms mean`))));
    }
  }
  return panel;
}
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
      if (index === rounds.length-1) {
        feedback.append(el('p','',bold(`${correct} of ${rounds.length} correct. `),
          'Now see how your reviewer handled the test cases.'),
          link({view:'cases'},'textLink','Explore saved reviews →'));
      }
      next.textContent = index===rounds.length-1?'Play again ↻':'Next review →';
      choices.hidden = true; next.hidden = false; next.focus({preventScroll:true});
    };
  }
  next.onclick = () => {index = (index+1)%rounds.length; show(); get('change').focus({preventScroll:true});};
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
      const target = ['#try','#uses','#start'].includes(location.hash) ? document.querySelector(location.hash) : home;
      target.scrollIntoView();
    }
    return;
  }
  const view=Object.hasOwn(views,params.view)?params.view:'overview';
  if (!returning) window.scrollTo(0,0);
  nav.replaceChildren();
  main.replaceChildren(el('p','','Loading local evidence…'));
  try {
    if (!inventory) {
      const health=await api('health');
      if(version!==generation)return;
      if(health.token_required && !token)return unlock(false);
      const {runs}=await api('runs');
      if(version!==generation)return;
      inventory=runs;
    }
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
      const data=detail?.summary.run_id===run?detail:await api('runs/'+encodeURIComponent(run));
      if(version!==generation)return;
      detail=data;
      const s=data.summary;
      const picker=select('Choose run',inventory.map(r=>[r.run_id,r.run_id]),run,id=>location.hash=href({view,run:id}));
      const head=div('line run',div('',div('line title',el('h1','',run),el('span','tag',run===inventory[0].run_id?'Latest run':'Saved run')),
        div('meta',el('code','',s.config_label),`${s.corpus_version} / ${s.split} / ${s.case_count} cases`,el('time','',when(s)))),el('label','picker','Run ',picker));
      main.replaceChildren(head,view==='cases'?explorer(data,params):overview(data));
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
