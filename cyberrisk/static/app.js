"use strict";
const $=s=>document.querySelector(s);
const state={user:null,view:"overview",request:0};
const levels=["critical","high","medium","low"];
const statuses=["open","in_progress","resolved","accepted"];
const types=["application","server","workstation","network","cloud","other"];
const labels={overview:"Overview",assets:"Asset inventory",findings:"Risk register",reports:"Reports",import:"Import & export",admin:"Administration"};
const subtitles={overview:"Exposure and remediation posture",assets:"Manage the systems and services you protect",findings:"Prioritize, assign and track vulnerabilities",reports:"Remediation performance and accountability",import:"Exchange findings with your authorized security tools",admin:"Workspace access and audit trail"};
const editable=()=>state.user?.role!=="viewer";
const tier=n=>n>=9?"critical":n>=7?"high":n>=4?"medium":"low";
const utcDate=()=>new Date().toISOString().slice(0,10);
function e(tag,props={},...children){
  const n=document.createElement(tag);
  for(const [k,v] of Object.entries(props)){
    if(k==="class")n.className=v;
    else if(k.startsWith("on"))n.addEventListener(k.slice(2),v);
    else if(k==="text")n.textContent=v;
    else if(k==="value")n.value=v;
    else if(k==="checked")n.checked=v;
    else if(k==="hidden")n.hidden=v;
    else n.setAttribute(k,String(v));
  }
  for(const child of children.flat(Infinity)){
    if(child==null)continue;
    n.append(child instanceof Node?child:document.createTextNode(String(child)));
  }
  return n;
}
function notice(message,error=false){
  const n=$("#feedback");n.hidden=false;n.className=error?"error":"";n.textContent=message;
}
function clearNotice(){$("#feedback").hidden=true}
async function api(path,body){
  const opts={credentials:"same-origin"};
  if(body!==undefined){
    opts.method="POST";
    opts.headers={"Content-Type":"application/json","X-CSRF-Token":state.user?.csrf||""};
    opts.body=JSON.stringify(body);
  }
  const r=await fetch("/api/"+path,opts);
  let data;
  try{data=await r.json()}catch{throw new Error("Unexpected server response")}
  if(!r.ok){
    if(r.status===401&&path!=="login"&&state.user){showLogin();throw new Error("Session expired. Sign in again.")}
    throw new Error(data.error||"Request failed");
  }
  return data;
}
function task(fn){return async ev=>{ev?.preventDefault();try{await fn(ev)}catch(err){notice(err.message,true)}}}
function button(text,fn,style="outline"){
  return e("button",{type:"button",class:style,onclick:task(fn)},text);
}
function badge(label){return e("span",{class:"badge "+label},label.replaceAll("_"," "));}
function table(headers,rows){
  if(!rows.length)return e("div",{class:"empty"},"No records match this view.");
  return e("div",{class:"scroll"},e("table",{},
    e("thead",{},e("tr",{},headers.map(h=>e("th",{scope:"col"},h)))),
    e("tbody",{},rows.map(row=>e("tr",{},row.map(value=>e("td",{},value??"—")))))));
}
function panel(title,sub,...contents){
  return e("section",{class:"panel"},e("header",{class:"panel-head"},e("div",{},e("h2",{},title),sub?e("p",{},sub):null)),...contents);
}
function label(text,node){return e("label",{},text,node)}
function input(name,props={}){return e("input",{name,...props})}
function select(name,values,selected="",empty=null){
  const n=e("select",{name},empty?e("option",{value:""},empty):null,values.map(v=>e("option",{value:v},v.replaceAll("_"," "))));
  n.value=selected;return n;
}
function formData(f){return Object.fromEntries(new FormData(f))}
function showLogin(){state.user=null;state.request++;$("#workspace").hidden=true;$("#login").hidden=false;if($("#modal").open)$("#modal").close()}
function showWorkspace(u){state.user=u;$("#login").hidden=true;$("#workspace").hidden=false;$("#adminNav").hidden=u.role!=="admin";$("#demo").hidden=!editable();$("#account").textContent=u.username+" · "+u.role;setView("overview")}
function modal(title,body){const d=$("#modal");$("#modalContent").replaceChildren(e("div",{class:"modal-head"},e("h2",{},title),button("Close",()=>d.close())),body);if(!d.open)d.showModal()}
async function setView(view){if(!state.user)return;state.view=view;const req=++state.request;$("#title").textContent=labels[view];$("#crumb").textContent=labels[view];$("#subtitle").textContent=subtitles[view];$("#nav").querySelectorAll("button").forEach(b=>b.classList.toggle("active",b.dataset.view===view));$("#content").replaceChildren(e("div",{class:"empty"},"Loading…"));try{const content=await ({overview,assets,findings,reports,import:transfer,admin})[view]();if(req===state.request)$("#content").replaceChildren(content)}catch(err){if(req===state.request){notice(err.message,true);$("#content").replaceChildren(e("div",{class:"empty"},"Could not load this view."))}}}
function metric(title,num,sub,cls=""){return e("div",{class:"metric "+cls},e("span",{},title),e("strong",{},num),e("small",{},sub))}
function due(f){return e("span",{class: f.due<utcDate()&&["open","in_progress"].includes(f.status)?"overdue":""},f.due)}
function riskBadge(f){return e("div",{class:"actions"},e("span",{class:"score"},f.risk.toFixed(1)),badge(tier(f.risk)))}
async function overview(){const d=await api("overview");const max=Math.max(1,...Object.values(d.distribution));const matrix=e("div",{class:"matrix"},e("span",{},""),levels.map(l=>e("span",{},l)),d.matrix.map((row,i)=>[e("strong",{},5-i),row.map((n,j)=>e("div",{class:"cell "+levels[j]+(n?" on":""),"aria-label":"Criticality "+(5-i)+", "+levels[j]+": "+n},n))]));
return e("div",{},e("div",{class:"metrics"},metric("Managed assets",d.assets,"Inventory total"),metric("Active findings",d.active,d.exploited+" marked exploited"),metric("Critical risks",d.critical,"Risk score ≥ 9","critical"),metric("Overdue remediation",d.overdue,"Past due date","high")),e("div",{class:"grid2"},panel("Risk distribution","Active findings by priority",levels.map(l=>e("div",{class:"chart-row"},e("span",{},l),e("progress",{max,value:d.distribution[l],class:l,"aria-label":l}),e("strong",{},d.distribution[l]))),e("p",{class:"muted"},d.resolved+" resolved of "+d.total+" registered findings")),panel("Exposure matrix","Asset criticality × risk tier",matrix,e("p",{class:"matrix-label"},"5 = mission critical · 1 = low importance"))),panel("Priority queue","Highest risk items requiring action",table(["Finding","Asset","Risk","Due","Status",""],d.priorities.map(f=>[f.title,f.asset,riskBadge(f),due(f),badge(f.status),button("Review",()=>openFinding(f.id),"small")])),button("View risk register",()=>setView("findings"))))}
function field(name,value="",props={}){return input(name,{value,...props})}
function checkbox(name,checked){return e("input",{name,type:"checkbox",checked:!!checked})}
function textarea(name,value="",props={}){const n=e("textarea",{name,...props});n.value=value;return n}
function assetForm(a=null){const form=e("form",{class:"form-grid",onsubmit:task(async ev=>{const data=formData(ev.target);data.exposed=ev.target.elements.exposed.checked;await api(a?"assets/"+a.id:"assets",data);$("#modal").close();notice(a?"Asset updated.":"Asset added.");await setView("assets")})},label("Asset name",field("name",a?.name||"",{required:"",maxlength:120})),label("Asset type",select("type",types,a?.type||"application")),label("Business owner",field("owner",a?.owner||"",{required:"",maxlength:120})),label("Criticality (1–5)",select("criticality",["1","2","3","4","5"],String(a?.criticality||3))),label("Internet exposed",checkbox("exposed",a?.exposed)),label("Notes",textarea("notes",a?.notes||"",{maxlength:2000})),e("button",{class:"primary full"},a?"Save asset":"Add asset"));modal(a?"Edit asset":"Register an asset",form)}
async function assets(){const data=await api("assets");return panel("Asset inventory",data.length+" registered systems",editable()?e("div",{class:"actions"},button("Add asset",()=>assetForm(),"primary")):null,table(["Asset","Type","Owner","Criticality","Exposure","Active risks",""],data.map(a=>[a.name,a.type,a.owner,a.criticality+"/5",a.exposed?badge("high"):badge("internal"),a.active,editable()?button("Edit",()=>assetForm(a),"small"):"Read only"])))}
async function findingForm(f=null){const all=await api("assets");if(!all.length){notice("Register an asset before adding a finding.",true);return}const assetSelect=e("select",{name:"asset_id"},all.map(a=>e("option",{value:a.id},a.name)));if(f){assetSelect.value=f.asset_id;assetSelect.disabled=true}
const form=e("form",{class:"form-grid",onsubmit:task(async ev=>{const data=formData(ev.target);data.asset_id=Number(assetSelect.value);data.exploited=ev.target.elements.exploited.checked;if(f){await api("findings/"+f.id+"/edit",data)}else{await api("findings",data)}$("#modal").close();notice(f?"Finding updated.":"Finding registered.");await setView("findings")})},label("Asset",assetSelect),label("Reference / CVE",field("reference",f?.reference||"",{required:"",maxlength:100})),label("Title",field("title",f?.title||"",{required:"",maxlength:200})),label("Base score (0–10)",field("base_score",f?.base_score??"",{type:"number",min:0,max:10,step:0.1,required:""})),label("Assigned team or person",field("assignee",f?.assignee||"",{maxlength:120})),label("Due date (optional)",field("due",f?.due||"",{type:"date"})),label("Known exploitation (source-reported)",checkbox("exploited",f?.exploited)),e("div",{class:"full"},label("Evidence",textarea("evidence",f?.evidence||"",{maxlength:5000})),label("Remediation plan",textarea("remediation",f?.remediation||"",{maxlength:5000})),f?label("Reason for change",textarea("note","",{required:"",maxlength:2500})):null),e("button",{class:"primary full"},f?"Save finding":"Create finding"));modal(f?"Edit finding":"Register a finding",form)}
async function findings(){const severity=select("severity",levels,"","All priorities"),status=select("status",statuses,"","All statuses"),search=field("q","",{placeholder:"Search findings…",maxlength:120}),result=e("div");const load=async()=>{const data=await api("findings?"+new URLSearchParams({severity:severity.value,status:status.value,q:search.value}));result.replaceChildren(table(["Reference / finding","Asset","Risk","Status","Assignee","Due",""],data.map(f=>[e("div",{},e("strong",{},f.reference),e("div",{class:"muted"},f.title)),f.asset,riskBadge(f),badge(f.status),f.assignee||"Unassigned",due(f),button("Review",()=>openFinding(f.id),"small")])))};await load();return panel("Risk register","Up to 500 matching findings",editable()?button("New finding",()=>findingForm(),"primary"):null,e("form",{class:"filters",onsubmit:task(load)},label("Priority",severity),label("Status",status),label("Search",search),e("button",{class:"primary"},"Filter")),result)}
async function openFinding(id){const {finding:f,history}=await api("findings/"+id);const pairs=[["Asset",f.asset],["Risk score",riskBadge(f)],["Base score",f.base_score],["Status",badge(f.status)],["Assignee",f.assignee||"Unassigned"],["Due",due(f)],["Exposure",f.exposed?"Internet exposed":"Internal"],["Exploited",f.exploited?"Reported yes":"Not reported"]];const body=e("div",{},e("h3",{},f.title),e("div",{class:"detail-pair"},pairs.map(([k,v])=>e("div",{},e("small",{},k),v))),e("h3",{},"Evidence"),e("p",{class:"description"},f.evidence||"No evidence supplied"),e("h3",{},"Remediation"),e("p",{class:"description"},f.remediation||"No plan supplied"));const canEdit=editable()&&(f.status!=="accepted"||state.user.role==="admin");
if(canEdit){const opts=statuses.filter(s=>s!==f.status&&(s!=="accepted"||state.user.role==="admin"));body.append(button("Edit finding",()=>findingForm(f)),e("form",{onsubmit:task(async ev=>{await api("findings/"+id+"/status",formData(ev.target));await openFinding(id);await setView("findings")})},label("Change status",select("status",opts,opts[0])),label("Reason / verification evidence",textarea("note","",{required:"",maxlength:2500})),e("button",{class:"primary"},"Update status")))}
body.append(e("h3",{},"Activity history"),history.map(h=>e("div",{class:"note"},e("strong",{},h.action),e("div",{class:"muted"},h.actor+" · "+h.timestamp.replace("T"," ")),e("p",{},h.note))));if(editable())body.append(e("form",{onsubmit:task(async ev=>{await api("findings/"+id+"/note",formData(ev.target));await openFinding(id)})},label("Add investigation note",textarea("note","",{required:"",maxlength:2500})),e("button",{class:"primary"},"Add note")));modal(f.reference,body)}
async function reports(){const r=await api("report");const total=Object.values(r.statuses).reduce((a,b)=>a+b,0);const resolved=r.statuses.resolved;const percent=total?Math.round(100*resolved/total):0;return e("div",{},e("div",{class:"metrics"},metric("Total findings",total,"All registered"),metric("Resolved",resolved,percent+"% of total"),metric("On-time resolutions",r.resolved_on_time,"Against current due dates"),metric("Accepted risks",r.statuses.accepted,"Admin decisions")),panel("Remediation by business owner","As of "+r.date+" UTC",table(["Business owner","Total","Active","Overdue","Critical","Resolved","Accepted"],r.owners.map(o=>[o.owner,o.total,o.active,e("span",{class:o.overdue?"overdue":""},o.overdue),o.critical,o.resolved,o.accepted])),e("div",{class:"actions"},button("Print report",()=>window.print()),e("a",{href:"/api/export",download:"cyberrisk-register.csv"},"Export full register"))))}
async function transfer(){const exportLink=e("a",{href:"/api/export",download:"cyberrisk-register.csv"},"Download risk register CSV");const content=e("div",{},panel("Export register","Includes all findings and current risk scores",exportLink));if(editable()){const box=textarea("csv","",{placeholder:"asset,reference,title,base_score,exploited,evidence,remediation,assignee,due",rows:9,required:""});const file=input("file",{type:"file",accept:".csv,text/csv",onchange:task(async ev=>{const f=ev.target.files[0];if(!f)return;if(f.size>200000)throw new Error("Choose a CSV smaller than 200 KB.");box.value=(await f.text()).replace(/^\uFEFF/,"")})});content.append(panel("Import findings","Create the listed assets first. Duplicate asset/reference pairs are skipped; invalid rows reject the batch.",e("p",{class:"muted"},"Required columns: asset, reference, title, base_score, exploited, evidence, remediation, assignee, due. Maximum 500 rows."),e("form",{onsubmit:task(async ev=>{const result=await api("import",{csv:box.value.replace(/^\uFEFF/,"")});notice(result.inserted+" imported · "+result.duplicates+" duplicates");box.value=""})},label("Select CSV file",file),label("CSV content",box),e("button",{class:"primary"},"Import findings"))))}return content}
async function admin(){const [users,audit]=await Promise.all([api("users"),api("audit")]);return e("div",{},panel("User access","Administrator, analyst and read-only viewer",e("form",{class:"filters",onsubmit:task(async ev=>{await api("users",formData(ev.target));notice("User created.");await setView("admin")})},label("Username",field("username","",{required:"",maxlength:40})),label("Role",select("role",["viewer","analyst","admin"],"viewer")),label("Password",field("password","",{type:"password",required:"",minlength:12,maxlength:128,autocomplete:"new-password"})),e("button",{class:"primary"},"Add user")),table(["Username","Role","Created"],users.map(u=>[u.username,u.role,u.created_at]))),panel("Audit trail","Latest 500 operational and access actions",table(["Time","Actor","Action","Detail"],audit.map(a=>[a.timestamp,a.actor,a.action,a.detail]))))}
$("#loginForm").addEventListener("submit",async ev=>{ev.preventDefault();const form=ev.target,submit=form.querySelector("button");submit.disabled=true;$("#loginError").textContent="";try{showWorkspace(await api("login",formData(form)));form.reset()}catch(err){$("#loginError").textContent=err.message}finally{submit.disabled=false}});
$("#nav").addEventListener("click",ev=>{const b=ev.target.closest("button[data-view]");if(b){clearNotice();setView(b.dataset.view)}});
$("#refresh").addEventListener("click",()=>setView(state.view));
$("#demo").addEventListener("click",task(async()=>{const d=await api("demo",{});notice("Synthetic data: "+d.assets+" assets and "+d.findings+" findings added.");await setView(state.view)}));
$("#logout").addEventListener("click",task(async()=>{await api("logout",{});showLogin()}));
(async()=>{try{showWorkspace(await api("me"))}catch{showLogin()}})();
