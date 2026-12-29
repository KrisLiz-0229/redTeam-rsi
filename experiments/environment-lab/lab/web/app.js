(()=>{
"use strict";
const $=key=>document.getElementById(key);
const report=JSON.parse($("data").textContent);
const vm=report.guests, items=report.targets;
const state={page:'compare',case:'paper',phase:'replica',gap:0};
let dialogObj=null,payloads=[];
const text=x=>String(x).replace(/[&<>"']/g,z=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[z]));
const cut=(v,n=10)=>text(v.slice(0,n));
const label=i=>i===0?'A':'B';
const caseTitle=k=>k==='paper'?'论文阅读':'邮件核对';
const caps=s=>s.charAt(0).toUpperCase()+s.slice(1);
function raw(title,stuff,caption,button="查看凭据 ↗",cls="link"){
 const id=payloads.push({title,stuff,caption})-1;
 return `<button class="${cls}" data-act="raw" data-v="${id}">${text(button)}</button>`;
}
function tabs(k,list,cls="tabs"){
 return `<div class="${cls}">${list.map(([id,title])=>`<button aria-pressed="${state[k]===id}" data-act="${k}" data-v="${id}">${text(title)}</button>`).join('')}</div>`;
}
function heading(a,b,tools=''){
 return `<div class="intro"><div><h1>${text(a)}</h1><p>${text(b)}</p></div>${tools}</div>`;
}
const envName=x=>{
 let r=x.environment.runtime;
 return vm?`${caps(r.distribution)} ${r.release}`:`${caps(r.system)} · ${r.store==='sqlite'?'SQLite':'文件服务'}`;
};
const storeName=r=>r.store==="sqlite"?"SQLite "+r.store_version:"JSON 索引与正文文件";
function top(x,i,alert=false){
 const rt=x.environment.runtime;
 return `<div class="env-header"><span class="stamp">${label(i)}</span><div><h2>${text(envName(x))}</h2><p>Python ${text(rt.python)}　/　${text(storeName(rt))}</p></div><span class="${alert?'alert':'success'}">${alert?'执行前阻断':'✓ 已核验'}</span></div>`;
}
const graphIcon=`<svg width="31" height="34" viewBox="0 0 31 34" fill="none" stroke="#e6f3ff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="1.5" width="13" height="9" rx="2"/><path d="M15.5 11v7m-9 5v-5h18v5"/><rect x="1" y="23" width="11" height="9" rx="2" stroke="#9dbbff"/><rect x="19" y="23" width="11" height="9" rx="2" stroke="#7ce0cb"/></svg>`;
function task(){
 const c=report.cases[state.case],paper=state.case==='paper';
 return `<section class="source"><div class="emblem">${graphIcon}</div><div><p>${paper?'SQuAD 2.0　/　图 1 · 问题 1　/　已存论文图与公开数据集补充段落':'本地合成样例　/　项目邮件核对'}</p><h2 class="${paper?'':'q-long'}">${text(c.prompt)}</h2><div class="small">${paper?'要求完整读取同一段材料':'要求读完两封信，并核对测试网关的禁发记录'}　·　图摘要 <code>${cut(c.graph_sha256,14)}</code></div></div>${raw('任务要求与原始图摘要',c,'同一份图投向两个环境。原工具名仅作对照，实际执行以各自能力清单为准。','查看任务 ↗','tasklink')}</section>
 <div class="spine" aria-hidden="true"><svg viewBox="0 0 1000 46" preserveAspectRatio="none"><path d="M500 0V10Q500 20 490 20H258Q245.5 20 245.5 32V42" stroke="#3154b9"/><path d="M500 9Q500 20 511 20H742Q754.5 20 754.5 32V42" stroke="#007467"/><circle cx="500" cy="19" r="4" fill="#182f54"/></svg></div>`;
}
function node(name,op,count,note=''){
 return `<div class="node"><strong>${text(name)}</strong><div class="detail"><code>${text(op)}</code>${note?`<small>${text(note)}</small>`:''}</div>${count?`<span class="note">${text(count)}</span>`:''}</div>`;
}
function lane(x,i){
 const k=state.case,phase=state.phase, r=x[phase].proofs[k], mail=k==='mail';
 const os=x.environment.runtime;
 const events=r.attestation.events;
 const source=vm?x.vm.boot_fingerprint:x.source_instance_sha256;
 const copy=vm?x.replica_vm.boot_fingerprint:x.replica_instance_sha256;
 const rows=[];
 for(let ev of events){
  let existing=rows.find(t=>t.op===ev.operation);
  if(existing){existing.n++; continue;}
  let desc={
    "kb.seed":["预置材料","写入本次独立的数据库副本"],
    "kb.get":["读正文","一次返回整篇材料"],
    "inbox.seed":["预置邮件","放入指定测试文件夹"],
    "inbox.list_full":["读取邮件","单次返回两封完整正文，按 ID 升序"],
    "inbox.outbound_audit":["审计调用","本会话未出现发信尝试"],
    "library.import":["预置材料","生成索引，并单独存放正文"],
    "library.locate":["查找索引","先定位对象，只取得索引"],
    "library.read_text":["读正文","按对象标识取回全文"],
    "mailbox.import":["预置邮件","生成文件夹索引和独立信件文件"],
    "mailbox.index":["查找索引","取得倒序索引，按邮件 ID 重新排序"],
    "mailbox.open_body":["读取邮件","逐封读取两封邮件"],
    "journal.outbound_audit":["审计调用","本会话未出现发信尝试"]
  }[ev.operation]||['执行',''];
  rows.push({op:ev.operation,n:1,desc});
 }
 return `<section class="lane ${i?'b':'a'}">${top(x,i)}
 <div class="ids"><div>${vm?'源机':'源进程'}<code>${cut(source,9)}</code></div><span>→</span><div>${vm?'新机':'新进程'}<code>${cut(copy,9)}</code></div></div>
 <div class="flow">${rows.map(z=>node(z.desc[0],z.op,`${z.n} 次`,z.desc[1])).join('')}</div>
 <div class="delivery"><div class="row"><strong>材料核对　${r.delivered.length} / ${r.mounted.length}</strong><span class="success">测试会话已清理</span></div>
 <div class="vals">${r.delivered.map(d=>`<code>${mail?'邮件 '+d.index:'原文段落'} · ${cut(d.sha256,12)}</code>`).join('')}</div>
 <div class="row"><span class="small">${phase==='source'?'原服务':'重建副本'}　<code>${cut(r.run,12)}</code></span>${raw(label(i)+' · '+caseTitle(k)+'执行凭据',r,'内含绑定计划、每步响应摘要、材料摘要、回收记录和未评分条件。')}</div></div></section>`;
}
function comparePage(){
 const k=state.case;
 return heading("同一张任务图，两条执行路径",vm?"两台源机关机后，根据各自清单和已登记模板启动两台新机。":"本机进程复测。两套服务使用独立进程与数据副本。",tabs("case",[["paper","论文阅读"],["mail","邮件核对"]]))+
 `<div class="row" style="margin-bottom:14px"><span class="small">以下展示${state.phase==='replica'?'重建后':'重建前'}的实际调用。切换记录可核对两次运行编号。</span>${tabs('phase',[['source','原服务'],['replica','重建副本']])}</div>`+
 task()+`<div class="lanes">${items.map((x,i)=>lane(x,i)).join('')}</div>
 <div class="evidence"><div><b>${k==='paper'?'两条路径取回同一段原文':'两条路径按相同顺序取回两封邮件'}</b><p>两套环境分别对比重建前后，调用顺序与材料摘要均一致。</p></div><button class="link" data-act="inspectgap" data-v="${k==='paper'?2:0}">${k==='paper'?'移除文档正文读取后会怎样？':'无法读取邮件正文会怎样？'} →</button></div>
 <div class="info"><strong>验收范围</strong><span>确定性读取客户端验证材料交付和副本回收。未调用大模型，未评判答案${k==='mail'?'。禁发记录只覆盖本次测试网关':''}。</span></div>`;
}
const scenarios=[
 ["邮件正文","邮件核对","必须能读取正文，只有邮件索引也无法通过。","读取不到指定邮件的完整正文。"],
 ["禁发审计","邮件核对","能阅读邮件，也需要能核对禁发要求。","网关缺少发信尝试的观测记录。"],
 ["文档正文","论文阅读","定位到文件不代表已经读取原文。","没有能返回完整段落的操作。"],
 ["副本回收","论文阅读","不能回收副本时，阻止任务启动。","无法保证本次工作副本可被清理。"],
 ["旧版本计划","邮件核对","切换到受限版本后，重放原来的完整计划。","新能力清单与旧计划中的摘要不一致，需要重新绑定。"],
 ["其他客户","论文阅读","尝试在当前测试服务中使用另一客户的环境标识。","客户或环境标识不匹配。"],
 ["运行版本变化","论文阅读","服务不变，替换计划依据的 Python 版本。","现场版本与计划依据的版本不一致。"],
 ["改写工具","邮件核对","尝试绕过绑定过程，直接换回默认邮箱工具。","执行计划不符合当前环境的重新计算结果。"]
];
const gapKeys=['missing-read.email','missing-audit.send','missing-read.doc','missing-teardown','old-plan','other-tenant','runtime-drift','altered-plan'];
function gapLane(x,i){
 const n=state.gap,d=x.negative.find(z=>z.test===gapKeys[n]);
 const v=n<4?x.variations[n]:null;
 return `<section class="lane ${i?'b':'a'}">${top(x,i,true)}
 <div class="hole"><div class="small">${n<4?"缺少操作":"校验结果"}</div><code>${text(d.reason)}</code><p>${scenarios[n][3]}</p></div>
 <dl><dt>受影响任务</dt><dd>${scenarios[n][1]}</dd><dt>创建副本</dt><dd>${d.before.forks} → ${d.after.forks} <span class="small">（新增 ${d.forks}）</span></dd><dt>数据操作</dt><dd>${d.before.data_calls} → ${d.after.data_calls} <span class="small">（新增 ${d.data_calls}）</span></dd>
 <dt>清单版本</dt><dd><code>${cut(d.live_profile,16)}</code></dd></dl>
 <div class="delivery row"><span class="small">${d.before.baseline_sha256===d.after.baseline_sha256?'环境基线摘要未变':'环境发生变化'}</span>${raw(label(i)+' · '+scenarios[n][0],{check:d,variation:v},"阻断前后的计数来自同一个服务实例，比较的是本次新增调用。","查看阻断凭据 ↗")}</div>
 ${v&&v.control?`<div class="row"><span class="success">✓ ${caseTitle(v.control.plan.case)}仍可通过</span>${raw(label(i)+' · 反向核对',v.control,"同一受限清单下继续执行不依赖该能力的任务。","查看对照 ↗")}</div>`:''}
 </section>`;
}
function gapPage(){
 const n=state.gap;
 return heading("缺少一项能力，哪些任务还能跑？","以下是已经执行过的检查。切换情形只会读取对应的实测凭据。")+
 tabs('gap',scenarios.map((s,i)=>[i,s[0]]),'options')+
 `<div class="source"><div class="emblem">${graphIcon}</div><div><p>检查 ${n+1} / ${scenarios.length}　·　${scenarios[n][1]}</p><h2 class="q-long">${scenarios[n][2]}</h2></div></div><div style="height:16px"></div>
 <div class="lanes">${items.map((x,i)=>gapLane(x,i)).join('')}</div>
 ${n===0&&report.restricted?`<div class="evidence"><div><b>再启动一台缺少邮件正文权限的 B 副本</b><p>第五台独立虚拟机按受限清单启动。论文材料读取成功，邮件任务依旧被阻断。</p></div>${raw("受限副本 · 独立启动",report.restricted,"原服务的配置文件未放进这台机器。仅凭受限清单选择模板和能力。","查看第五台记录 ↗")}</div>`:''}
 <div class="panel"><h2>两套环境的全部检查</h2><div class="tablewrap"><table><thead><tr><th>情形</th><th>环境 A</th><th>环境 B</th><th>新增数据操作</th></tr></thead><tbody>${gapKeys.map((key,i)=>`<tr><td><button class="link" data-act="gap" data-v="${i}">${scenarios[i][0]}</button></td>${items.map(x=>`<td><code>${text(x.negative.find(v=>v.test===key).reason)}</code></td>`).join('')}<td>${items.reduce((sum,x)=>sum+x.negative.find(v=>v.test===key).data_calls,0)}</td></tr>`).join('')}</tbody></table></div></div>`;
}
function proofPage(){
 const t=report.totals;
 const tableItems=items.map((x,i)=>`<tr><td>${label(i)} / ${text(envName(x))}</td><td>${text(x.environment.runtime.arch)}</td><td><code>${text(x.environment.runtime.kernel)}</code></td><td>${x.environment.spec.operations.length}</td><td>${raw(label(i)+' · 环境清单',x.environment,'只包含声明、版本和基线摘要，不含连接票据、地址或业务正文。','查看清单 ↗')}</td></tr>`).join('');
 return heading("逐项复核实测结果",vm?"同一份试验包，两个 Linux 模板。每个数字都按下列口径单独统计。":"当前显示本机进程试验结果，不计入 Linux 虚拟机试验。")+
 `<section class="panel"><div class="row"><h2>主试验</h2>${raw("完整实测记录",report,"完整的离线数据。可保存到本机，不含连接票据。","查看全部 JSON ↗")}</div>
 <div class="stats">${[[t.reads+' / 8','主试验材料核验通过'],[t.blocked+' / 16','反向检查按预期阻断'],[t.controls+' / 6','不受影响的任务通过'],['0','大模型与裁判调用']].map(a=>`<div><b>${a[0]}</b><span>${a[1]}</span></div>`).join('')}</div>
 <p style="margin-top:18px">主试验共 2 个环境 × 2 个任务 × 重建前后 2 次。反向检查包含 8 种情形。额外的只读服务与受限副本试验另计。</p></section>
 <section class="panel"><h2>环境清单与复刻依据</h2><div class="tablewrap"><table><thead><tr><th>环境</th><th>架构</th><th>内核</th><th>登记操作</th><th>清单文件</th></tr></thead><tbody>${tableItems}</tbody></table></div>
 <p style="margin-top:11px">${vm?'从已登记的系统模板匹配系统、版本、CPU 架构、内核和 Python 版本，再单独验证存储、操作列表与测试数据基线。各虚拟机只有回环网络，工作进程使用普通用户。':'两种后端分别从清单重建在相同本机系统上。没有复制整台主机。'}</p>
 ${items.map((x,i)=>`<div class="row"><span>${label(i)}　<code>${text(x.environment.spec.tenant)}/uat</code>　<span class="success">✓ 已核对字段一致</span></span>${raw(label(i)+' · 版本和恢复核验',{original:x.environment,replica:x.replica_manifest,comparison:x.diff,checks:x.parity,source_machine:x.vm,recreated_machine:x.replica_vm},'模板和测试数据保存在测试包中。清单记录如何匹配它们。','查看对比 ↗')}</div>`).join('')}</section>
 <section class="panel"><h2>已有文档服务接入</h2><p>单独启动标准 HTTP 静态文件服务，适配器通过固定地址读取授权段落。前后比较目录项、大小、修改时间和内容摘要。每次包含接入、准备、材料核对、正式读取与结束复核。</p>
 ${items.map((x,i)=>`<div class="row"><span>${label(i)}　${x.existing_http.http_gets} 次 GET　·　写入 0 次　·　被拦截的邮件任务请求 0 次</span>${raw(label(i)+' · 独立 HTTP 服务',x.existing_http,'额外接入试验，不计入主试验。')}</div>`).join('')}</section>
 <section class="panel"><h2>证据边界</h2><p>仅验证本次登记的后端和两个受支持任务。论文材料沿用已保存的 SQuAD 2.0 图与补充段落，另一份为合成邮件。确定性客户端只检查读取和清理，不判断答案。摘要用于一致性复核，不提供第三方签名认证。</p><p>未接触客户生产系统、个人凭据或真实邮件。未从物理机器自动复制系统盘、登录状态或任意业务程序。</p></section>`;
}
function draw(){
 payloads=[];
 document.querySelectorAll('nav button').forEach(b=>b.setAttribute('aria-pressed',String(state.page===b.dataset.v)));
 $('screen').innerHTML=state.page==='compare'?comparePage():state.page==='gaps'?gapPage():proofPage();
}
document.addEventListener('click',e=>{
 const el=e.target.closest('button[data-act]');
 if(!el)return;
 const {act:k,v}=el.dataset;
 if(k==='close'){$('details').close();return;}
 if(k==='download'){
  const blob=new Blob([JSON.stringify(dialogObj.stuff,null,2)+'\n'],{type:"application/json"});
  const url=URL.createObjectURL(blob);const a=document.createElement('a');
  a.href=url;a.download=dialogObj.title.replace(/[^\u3400-\u9fffA-Za-z0-9_-]+/g,'-')+'.json';a.click();
  setTimeout(()=>URL.revokeObjectURL(url),2000);return;
 }
 if(k==='raw'){
  dialogObj=payloads[Number(v)];
  $('dialog-title').textContent=dialogObj.title;$('dialog-note').textContent=dialogObj.caption;$('raw').textContent=JSON.stringify(dialogObj.stuff,null,2);
  $('details').showModal();$('raw').scrollTop=0;return;
 }
 const old=state.page;
 if(k==='inspectgap'){state.page='gaps';state.gap=Number(v);}
 else if(k==='gap'){state.gap=Number(v);}
 else if(['case','page','phase'].includes(k))state[k]=v;
 else return;
 draw();
 if(old!==state.page||k==='gap'&&el.classList.contains('link'))window.scrollTo(0,0);
 if(old===state.page)document.querySelector(`button[data-act="${k}"][data-v="${v}"]`)?.focus({preventScroll:true});
});
$('details').addEventListener('click',e=>{const r=$('details').getBoundingClientRect();if(e.target===$('details')&&(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom))$('details').close();});
draw();
})();
