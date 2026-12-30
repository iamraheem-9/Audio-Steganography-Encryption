const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const fmt=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(2)+' MB';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function toast(m,err){const t=document.createElement('div');t.className='toast'+(err?' err':'');t.textContent=m;$('#toasts').append(t);setTimeout(()=>t.remove(),5500)}

/* ---------- intro, local authentication, and application session ---------- */
(function(){
  const intro=$('#intro'),v1=$('#v1'),start=$('#start'),background=$('#applicationBackground');let done=false;
  const finish=()=>{if(done)return;done=true;intro.classList.add('out');v1.pause();background.play().catch(()=>background.classList.add('unavailable'));openSession();setTimeout(()=>intro.remove(),1000)};
  v1.onended=finish;v1.onerror=finish;$('#skip').onclick=finish;
  const play=()=>v1.play().then(()=>{start.hidden=true}).catch(()=>{start.hidden=false});
  start.onclick=()=>{start.hidden=true;v1.play().catch(finish)};
  play();
})();

let currentUser=null,recoveryReturnToApp=false,recoveryContinueMessage='';
function showAuth(view='signIn',message='',error=false){
  $('#auth').hidden=false;$('#app').hidden=true;$('#recoveryCodeScreen').hidden=true;
  const views={signIn:'#signIn',signUp:'#signUp',forgotPassword:'#forgotPassword'};
  Object.entries(views).forEach(([key,selector])=>{$(selector).hidden=key!==view});
  const targets={signIn:'#signInMessage',signUp:'#signUpMessage',forgotPassword:'#recoveryMessage'};
  Object.values(targets).forEach(selector=>{$(selector).textContent='';$(selector).className='auth-message'});
  if(targets[view]){const target=$(targets[view]);target.textContent=message;target.className='auth-message'+(error?' error':'')}
}
function showRecoveryCode(code,heading,message,returnToApp=false,continueMessage=''){
  recoveryReturnToApp=returnToApp;recoveryContinueMessage=continueMessage;$('#auth').hidden=false;$('#app').hidden=true;
  ['#signIn','#signUp','#forgotPassword'].forEach(selector=>$(selector).hidden=true);$('#recoveryCodeScreen').hidden=false;
  $('#recoveryCodeHeading').textContent=heading;$('#recoveryCodeMessage').textContent=message;$('#oneTimeRecoveryCode').textContent=code;
}
function showApp(user){currentUser=user;$('#auth').hidden=true;$('#app').hidden=false;$('#signedInAs').textContent=user.full_name||user.username;route();loadUsageStats();recent()}
async function authRequest(path,data){const response=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});let result={};try{result=await response.json()}catch{}if(!response.ok)throw Error(result.detail||'The request could not be completed.');return result}
$$('[data-auth-view]').forEach(button=>button.addEventListener('click',()=>{
  const view=button.dataset.authView;if(view==='forgotPassword'&&$('#loginIdentity').value.includes('@'))$('#recoveryEmail').value=$('#loginIdentity').value.trim();showAuth(view)
}));
$$('[data-toggle-password]').forEach(button=>button.addEventListener('click',()=>{const input=$('#'+button.dataset.togglePassword),visible=input.type==='password';input.type=visible?'text':'password';button.textContent=visible?'Hide':'Show'}));
$('#signInForm').addEventListener('submit',async event=>{
  event.preventDefault();const identity=$('#loginIdentity').value.trim(),password=$('#loginPassword').value;
  if(!identity||!password)return showAuth('signIn','Enter your username or email and password.',true);
  const button=$('#signInForm button[type="submit"]');button.disabled=true;
  try{const result=await authRequest('/api/auth/login',{identity,password});$('#loginPassword').value='';showApp(result.user)}
  catch(error){showAuth('signIn',error.message,true)}finally{button.disabled=false}
});
$('#signUpForm').addEventListener('submit',async event=>{
  event.preventDefault();const full_name=$('#registerName').value.trim(),username=$('#registerUsername').value.trim(),email=$('#registerEmail').value.trim(),password=$('#registerPassword').value,confirm=$('#registerConfirm').value;
  if(!full_name||!username||!email||!password||!confirm)return showAuth('signUp','Complete every field to create an account.',true);
  if(!$('#registerEmail').checkValidity())return showAuth('signUp','Enter a valid email address.',true);
  if(password.length<10||password.length>256||!/[A-Za-z]/.test(password)||!/[0-9]/.test(password))return showAuth('signUp','Use at least 10 characters with a letter and a number.',true);
  if(password!==confirm)return showAuth('signUp','The passwords do not match.',true);
  const button=$('#signUpForm button[type="submit"]');button.disabled=true;
  try{const result=await authRequest('/api/auth/register',{full_name,username,email,password});$('#signUpForm').reset();showRecoveryCode(result.recovery_code,'Save your recovery code','This code is needed to reset your password. It will not be shown again after you continue.',false,'Your account is ready. Sign in to continue.')}
  catch(error){showAuth('signUp',error.message,true)}finally{button.disabled=false}
});
$('#forgotPasswordForm').addEventListener('submit',async event=>{
  event.preventDefault();const email=$('#recoveryEmail').value.trim(),recovery_code=$('#recoveryCode').value.trim(),new_password=$('#recoveryNewPassword').value,confirm_password=$('#recoveryConfirmPassword').value;
  if(!email||!recovery_code||!new_password||!confirm_password)return showAuth('forgotPassword','Complete every recovery field.',true);
  if(!$('#recoveryEmail').checkValidity())return showAuth('forgotPassword','Enter a valid email address.',true);
  if(new_password.length<10||new_password.length>256||!/[A-Za-z]/.test(new_password)||!/[0-9]/.test(new_password))return showAuth('forgotPassword','Use at least 10 characters with a letter and a number.',true);
  if(new_password!==confirm_password)return showAuth('forgotPassword','The new passwords do not match.',true);
  const button=$('#forgotPasswordForm button[type="submit"]');button.disabled=true;
  try{const result=await authRequest('/api/auth/reset-password',{email,recovery_code,new_password,confirm_password});$('#forgotPasswordForm').reset();$('#loginIdentity').value=email;$('#loginPassword').value='';showRecoveryCode(result.recovery_code,'Password updated','Your old recovery code has been replaced. Save this new code securely before continuing.',false,'Password updated. Sign in with your new password.')}
  catch(error){showAuth('forgotPassword',error.message,true)}finally{button.disabled=false}
});
$('#recoveryCodeContinue').addEventListener('click',()=>{const message=recoveryContinueMessage,backToApp=recoveryReturnToApp,code=$('#oneTimeRecoveryCode');code.textContent='';if(backToApp&&currentUser)showApp(currentUser);else showAuth('signIn',message)});
$('#copyRecoveryCode').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('#oneTimeRecoveryCode').textContent);toast('Recovery code copied. Store it somewhere private.')}catch{toast('Select the code and copy it manually.',true)}});
$('#recoveryCodeButton').addEventListener('click',async()=>{const button=$('#recoveryCodeButton');button.disabled=true;try{const result=await authRequest('/api/auth/recovery-code',{});showRecoveryCode(result.recovery_code,'Your new recovery code','This replaces any previous code. Save it securely; it will only be shown once.',true)}catch(error){toast(error.message,true)}finally{button.disabled=false}});
$('#logoutButton').addEventListener('click',async()=>{try{await authRequest('/api/auth/logout',{});currentUser=null;$('#loginPassword').value='';showAuth('signIn','You have signed out.')}catch(error){toast(error.message,true)}});
async function openSession(){try{const result=await fetch('/api/auth/session').then(response=>response.json());if(result.authenticated)showApp(result.user);else showAuth('signIn')}catch{showAuth('signIn','The local service is unavailable. Restart the application and try again.',true)}}

/* ---------- routing ---------- */
const pages=['dashboard','encode','decode','quality','security','watermark','batch','history','about','team','settings'];
function route(){const p=pages.includes(location.hash.slice(1))?location.hash.slice(1):'dashboard';pages.forEach(n=>{$('#'+n).hidden=n!==p});$$('nav a').forEach(a=>a.classList.toggle('on',a.hash==='#'+p));if(p==='history')loadHistory();scrollTo(0,0)}
addEventListener('hashchange',route);route();

/* ---------- API helpers ---------- */
function post(url,fd,onp){return new Promise((res,rej)=>{const x=new XMLHttpRequest();x.open('POST',url);
  if(onp)x.upload.onprogress=e=>e.lengthComputable&&onp(e.loaded/e.total);
  x.onload=()=>{let j={};try{j=JSON.parse(x.responseText)}catch{}x.status<300?res(j):rej(Error(typeof j.detail==='string'?j.detail:'Request failed ('+x.status+')'))};
  x.onerror=()=>rej(Error('Cannot reach the server. Is the backend running?'));x.send(fd)})}
async function poll(id,cb){for(;;){const r=await fetch('/api/jobs/'+id);if(!r.ok)throw Error('Job expired. Please try again.');const j=await r.json();cb(j);if(j.status!=='running')return j;await sleep(350)}}
function attachReportActions(parent,jobId){
  const group=document.createElement('div');group.className='report-actions';
  const generate=document.createElement('button');generate.type='button';generate.className='btn solid';generate.textContent='Generate PDF Report';
  const preview=document.createElement('button');preview.type='button';preview.className='btn';preview.textContent='Preview PDF';preview.disabled=true;
  const save=document.createElement('button');save.type='button';save.className='btn';save.textContent='Save PDF';save.disabled=true;
  let pdfUrl=null;
  generate.onclick=async()=>{
    generate.disabled=true;generate.textContent='Generating PDF…';
    try{
      const response=await fetch(`/api/jobs/${encodeURIComponent(jobId)}/report`);
      if(!response.ok){let error='The PDF report could not be generated.';try{error=(await response.json()).detail||error}catch{}throw Error(error)}
      const blob=await response.blob();if(blob.type!=='application/pdf')throw Error('The server returned an invalid PDF report.');
      if(pdfUrl)URL.revokeObjectURL(pdfUrl);pdfUrl=URL.createObjectURL(blob);preview.disabled=false;save.disabled=false;
      generate.textContent='PDF Report Ready';toast('PDF report generated.');
    }catch(err){generate.textContent='Generate PDF Report';toast(err.message,true)}
    finally{generate.disabled=false}
  };
  preview.onclick=()=>{if(pdfUrl){const tab=window.open(pdfUrl,'_blank');if(!tab)toast('The preview window was blocked. Use Save PDF instead.',true)}};
  save.onclick=()=>{if(!pdfUrl)return;const a=document.createElement('a');a.href=pdfUrl;a.download=`audio_operation_${jobId.slice(0,12)}.pdf`;document.body.append(a);a.click();a.remove()};
  group.append(generate,preview,save);parent.append(group);
}
const bar=(box,pct,txt)=>{box.hidden=false;box.querySelector('i').style.width=pct+'%';box.querySelector('p').textContent=txt};
const log=()=>{recent();loadUsageStats()};
function recentLocal(){const a=JSON.parse(localStorage.getItem('act')||'[]'),ul=$('#recent');ul.textContent='';if(!a.length)ul.innerHTML='<li>No activity yet.</li>';
  a.forEach(i=>{const li=document.createElement('li');li.textContent=`${i.ok?'✓':'✗'} ${i.type} · ${i.name} · ${i.t}`;ul.append(li)})}
async function recent(){const ul=$('#recent');try{const rows=await fetch('/api/history?limit=4').then(r=>r.json());ul.textContent='';if(!rows.length){ul.innerHTML='<li>No activity yet.</li>';return}rows.forEach(i=>{const li=document.createElement('li');li.textContent=`${i.status==='success'?'Completed':'Failed'} ${i.operation} · ${i.input_name} · ${new Date(i.occurred_at).toLocaleString()}`;ul.append(li)})}catch{ul.textContent='History is unavailable.'}}
recent();

/* ---------- quality analysis and local playback ---------- */
let originalAudioUrl='',encodedAudioUrl='',lastWaveform=null;
function bindAudioFile(id,nameId,playerId,which){
  const input=$('#'+id),name=$('#'+nameId),player=$('#'+playerId);
  input.onchange=()=>{
    const f=input.files[0];name.textContent=f?f.name:(which==='original'?'Choose original audio':'Choose encoded audio');
    if(which==='original'){if(originalAudioUrl)URL.revokeObjectURL(originalAudioUrl);originalAudioUrl=f?URL.createObjectURL(f):'';player.src=originalAudioUrl}
    else{if(encodedAudioUrl)URL.revokeObjectURL(encodedAudioUrl);encodedAudioUrl=f?URL.createObjectURL(f):'';player.src=encodedAudioUrl}
  };
}
bindAudioFile('qualityOriginal','qualityOriginalName','originalPlayer','original');
bindAudioFile('qualityEncoded','qualityEncodedName','encodedPlayer','encoded');
function metricCard(title,value,help){const card=document.createElement('article');card.className='glass metric-card';const h=document.createElement('h3');h.textContent=title;const b=document.createElement('b');b.textContent=value;const p=document.createElement('p');p.textContent=help;card.append(h,b,p);return card}
async function loadUsageStats(){try{const s=await fetch('/api/history/summary').then(r=>r.json()),grid=$('#usageStats');grid.textContent='';grid.append(metricCard('Encode operations',s.encodes.toLocaleString(),'Completed encoding operations.'));grid.append(metricCard('Decode operations',s.decodes.toLocaleString(),'Completed decoding operations.'));grid.append(metricCard('Files processed',s.files_processed.toLocaleString(),'Cover and recovered payload files.'));grid.append(metricCard('Data hidden',fmt(s.hidden_bytes),'Uncompressed text and file bytes encoded.'))}catch{}}
loadUsageStats();
const HISTORY_PAGE=50;let historyOffset=0,historyTotal=0,historyTimer;
function operationLabel(operation,details={}){const names={encode:'Encode',decode:'Decode',batch_encode:'Batch encode',batch_decode:'Batch decode',watermark_embed:'Watermark embed',watermark_extract:'Watermark extract',watermark_verify:'Watermark verify'};return names[operation]||operation}
function statusLabel(status){return status==='success'?'Completed':status==='failed'?'Failed':status==='partial'?'Partially completed':status}
function historyCell(value){const td=document.createElement('td');td.textContent=value;return td}
function renderHistoryRow(r){const tr=document.createElement('tr');tr.className='history-row';tr.append(historyCell(r.job_id||`record-${r.id}`),historyCell(new Date(r.occurred_at).toLocaleString()),historyCell(operationLabel(r.operation)),historyCell(r.input_name||'—'),historyCell(r.output_name||'—'),historyCell(r.encryption||'Not available'),historyCell(r.payload_version?`v${r.payload_version}`:'—'),historyCell(fmt(Number(r.file_size||0))),historyCell(statusLabel(r.status)),historyCell(`${Number(r.duration_seconds||0).toFixed(2)} s`));
  const actions=document.createElement('td'),detail=document.createElement('button');detail.type='button';detail.className='btn';detail.textContent='Details';detail.onclick=()=>showHistoryDetail(r.id);actions.append(detail);
  if(r.report_available){const preview=document.createElement('a');preview.className='btn';preview.target='_blank';preview.rel='noopener';preview.href=`/api/history/${r.id}/report`;preview.textContent='Preview PDF';const save=document.createElement('a');save.className='btn';save.href=`/api/history/${r.id}/report?download=true`;save.textContent='Download PDF';actions.append(preview,save)}else{const availability=document.createElement('span');availability.className='mono';availability.textContent=(r.operation==='watermark_extract'||r.operation==='watermark_verify')?'No report':'Report expired';actions.append(availability)}
  tr.append(actions);return tr}
function detailRows(container,values){const dl=document.createElement('dl');dl.className='history-detail-grid';Object.entries(values).forEach(([key,value])=>{if(value===undefined||value===null||value==='')return;const dt=document.createElement('dt');dt.textContent=key.replaceAll('_',' ');const dd=document.createElement('dd');dd.textContent=typeof value==='object'?JSON.stringify(value):String(value);dl.append(dt,dd)});container.append(dl)}
async function showHistoryDetail(id){const panel=$('#historyDetail'),body=$('#historyDetailBody');panel.hidden=false;body.textContent='Loading job details…';try{const response=await fetch(`/api/history/${id}`);if(!response.ok)throw Error((await response.json()).detail||'Job details are unavailable.');const r=await response.json(),d=r.details||{};body.textContent='';detailRows(body,{job_id:r.job_id,operation:operationLabel(r.operation),status:statusLabel(r.status),started_at:r.started_at,finished_at:r.finished_at,processing_duration:`${Number(r.duration_seconds||0).toFixed(2)} s`,input_filename:r.input_name,output_filename:r.output_name,file_size_bytes:r.file_size,payload_size_bytes:r.payload_size,encryption:r.encryption,payload_version:r.payload_version?`v${r.payload_version}`:'Not available',compression:r.compression,integrity:r.integrity,audio_metadata:d.audio,output_audio_metadata:d.output_audio,watermark_status:d.watermark_status,watermark_metadata:d.watermark,error:d.error});const reportResponse=await fetch(`/api/history/${r.id}/reports`);if(!reportResponse.ok)throw Error('Could not load saved reports.');const reports=(await reportResponse.json()).items||[],section=document.createElement('section'),title=document.createElement('h4');section.className='report-actions';title.textContent='PDF reports';section.append(title);for(const report of reports){const item=document.createElement('div'),label=document.createElement('span');item.className='report-row';label.textContent=`${report.operation} · ${new Date(report.created_at).toLocaleString()} · ${fmt(report.file_size)} · ${report.status}`;item.append(label);if(report.status==='ready'){const preview=document.createElement('a'),save=document.createElement('a');preview.className='btn';preview.target='_blank';preview.rel='noopener';preview.href=report.preview_url;preview.textContent='Preview';save.className='btn solid';save.href=report.download_url;save.textContent='Download';item.append(preview,save)}section.append(item)}if(!reports.length&&r.report_available){const generate=document.createElement('a');generate.className='btn solid';generate.target='_blank';generate.rel='noopener';generate.href=`/api/history/${r.id}/report`;generate.textContent='Generate PDF Report';section.append(generate)}if(!reports.length&&!r.report_available){const note=document.createElement('p');note.className='mono';note.textContent='No saved report is available for this history item.';section.append(note)}body.append(section)}catch(error){body.textContent=error.message}}
async function loadHistory(loadMore=false){const body=$('#historyRows'),label=$('#historyLoadStatus'),more=$('#historyMore');if(!body)return;if(!loadMore){historyOffset=0;body.textContent='';label.textContent='Loading history…'}else{label.textContent='Loading more history…';more.disabled=true}
  try{const params=new URLSearchParams({search:$('#historySearch').value,operation:$('#historyOperation').value,status:$('#historyStatus').value,limit:String(HISTORY_PAGE),offset:String(historyOffset),start_date:$('#historyFrom').value,end_date:$('#historyTo').value,sort:$('#historySort').value});const response=await fetch('/api/history/page?'+params);if(!response.ok)throw Error((await response.json()).detail||'Could not load history.');const page=await response.json();historyTotal=page.total;if(!loadMore&&page.items.length===0){const tr=document.createElement('tr'),td=historyCell('No jobs match these filters.');td.colSpan=11;tr.append(td);body.append(tr)}else page.items.forEach(r=>body.append(renderHistoryRow(r)));historyOffset+=page.items.length;more.hidden=!page.has_more;label.textContent=`Showing ${historyOffset} of ${historyTotal} history records.`}
  catch(error){label.textContent=error.message;if(!loadMore){const tr=document.createElement('tr'),td=historyCell('History is unavailable. Use Refresh to try again.');td.colSpan=11;tr.append(td);body.append(tr)}toast(error.message,true)}finally{more.disabled=false}}
$('#historySearch').oninput=()=>{clearTimeout(historyTimer);historyTimer=setTimeout(()=>loadHistory(false),180)};$('#historyOperation').onchange=()=>loadHistory(false);$('#historyStatus').onchange=()=>loadHistory(false);$('#historyFrom').onchange=()=>loadHistory(false);$('#historyTo').onchange=()=>loadHistory(false);$('#historySort').onchange=()=>loadHistory(false);
$('#historyRefresh').onclick=()=>loadHistory(false);$('#historyMore').onclick=()=>loadHistory(true);$('#historyReset').onclick=()=>{$('#historySearch').value='';$('#historyOperation').value='all';$('#historyStatus').value='all';$('#historyFrom').value='';$('#historyTo').value='';$('#historySort').value='newest';loadHistory(false)};$('#historyDetailClose').onclick=()=>{$('#historyDetail').hidden=true};
$('#historyClear').onclick=async()=>{if(!confirm('Delete all locally stored activity records?'))return;try{await fetch('/api/history',{method:'DELETE'});await loadHistory(false);await loadUsageStats();recent();toast('Activity history deleted.')}catch{toast('Could not delete activity history.',true)}};
function drawWaveform(w){
  const canvas=$('#waveform'),rect=canvas.getBoundingClientRect(),scale=window.devicePixelRatio||1;
  canvas.width=Math.max(1,Math.round(rect.width*scale));canvas.height=Math.max(1,Math.round(230*scale));
  const ctx=canvas.getContext('2d');ctx.scale(scale,scale);const width=rect.width,height=230,mid=height/2;
  ctx.clearRect(0,0,width,height);ctx.strokeStyle='rgba(255,255,255,.14)';ctx.beginPath();ctx.moveTo(0,mid);ctx.lineTo(width,mid);ctx.stroke();
  const draw=(lo,hi,color)=>{ctx.strokeStyle=color;ctx.lineWidth=1;ctx.beginPath();for(let i=0;i<lo.length;i++){const x=i*Math.max(1,width-1)/Math.max(1,lo.length-1);ctx.moveTo(x,mid-hi[i]*mid*.92);ctx.lineTo(x,mid-lo[i]*mid*.92)}ctx.stroke()};
  draw(w.original_min,w.original_max,'#8fc7ff');draw(w.encoded_min,w.encoded_max,'#b9e2b0');
}
$('#qualityForm').onsubmit=async e=>{
  e.preventDefault();const original=$('#qualityOriginal').files[0],encoded=$('#qualityEncoded').files[0],btn=$('#qualityGo'),out=$('#qualityOut'),prog=$('#qualityProg');
  if(!original||!encoded){toast('Choose both the original and encoded audio files.',true);return}
  const fd=new FormData();fd.append('original',original);fd.append('encoded',encoded);btn.disabled=true;out.textContent='';$('#qualityResults').hidden=true;
  try{
    bar(prog,5,'Uploading audio for comparison…');const r=await post('/api/quality',fd,p=>bar(prog,Math.max(5,Math.round(p*95)),`Uploading ${Math.round(p*100)}%`));
    const metrics=$('#qualityMetrics');metrics.textContent='';
    metrics.append(metricCard('MSE',r.mse.toExponential(3),'Mean squared normalized sample error; lower is closer.'));
    metrics.append(metricCard('PSNR',r.perfect_match?'∞ dB':r.psnr_db.toFixed(2)+' dB','Peak signal-to-noise ratio; not a detectability guarantee.'));
    metrics.append(metricCard('SNR',r.perfect_match?'∞ dB':r.silent_original?'Undefined':r.snr_db.toFixed(2)+' dB','Signal power compared with the sample difference.'));
    metrics.append(metricCard('RMSE',r.rmse.toExponential(3),'Root mean squared normalized sample error.'));
    metrics.append(metricCard('Samples modified',r.modified_percent.toFixed(3)+'%',`${r.max_abs_difference} maximum PCM units changed.`));
    metrics.append(metricCard('Audio',`${r.sample_rate.toLocaleString()} Hz · ${r.channels} ch`,`${r.bit_depth}-bit · ${r.duration_seconds.toFixed(2)} s · ${r.sample_count.toLocaleString()} samples`));
    metrics.append(metricCard('File sizes',`${fmt(r.original_size)} → ${fmt(r.encoded_size)}`,`${r.format} PCM samples compared without lossy conversion.`));
    lastWaveform=r.waveform;$('#qualityResults').hidden=false;drawWaveform(lastWaveform);bar(prog,100,'Analysis complete');toast('Audio comparison complete.');
  }catch(err){out.textContent='';const d=document.createElement('div');d.className='bad';d.textContent=err.message;out.append(d);prog.hidden=true}
  finally{btn.disabled=false}
};
addEventListener('resize',()=>{if(lastWaveform&&!$('#qualityResults').hidden)drawWaveform(lastWaveform)});

/* ---------- security analyzer ---------- */
function bindSecurityFile(inputId,nameId,placeholder){const input=$('#'+inputId);input.onchange=()=>{$('#'+nameId).textContent=input.files[0]?.name||placeholder}}
bindSecurityFile('securityEncoded','securityEncodedName','Choose encoded audio');
bindSecurityFile('securityOriginal','securityOriginalName','Choose original audio');
function drawSecurityChart(values){
  const canvas=$('#securityChart'),rect=canvas.getBoundingClientRect(),scale=window.devicePixelRatio||1;
  canvas.dataset.samples=JSON.stringify(values);
  canvas.width=Math.max(1,Math.round(rect.width*scale));canvas.height=Math.max(1,Math.round(170*scale));
  const ctx=canvas.getContext('2d');ctx.scale(scale,scale);const w=rect.width,h=170,max=Math.max(...values,1);
  ctx.clearRect(0,0,w,h);ctx.fillStyle='rgba(185,226,176,.78)';const gap=2,bw=w/values.length;
  values.forEach((v,i)=>{const bh=(v/max)*(h-8);ctx.fillRect(i*bw+gap/2,h-bh,Math.max(1,bw-gap),bh)});
}
$('#securityForm').onsubmit=async e=>{
  e.preventDefault();const encoded=$('#securityEncoded').files[0],original=$('#securityOriginal').files[0],btn=$('#securityGo'),out=$('#securityOut');
  if(!encoded){toast('Choose an encoded audio file.',true);return}
  const fd=new FormData();fd.append('encoded',encoded);if(original)fd.append('original',original);btn.disabled=true;out.textContent='Analyzing samples…';$('#securityMetrics').hidden=true;
  try{
    const r=await post('/api/security',fd),grid=$('#securityMetrics');grid.textContent='';
    const items=[
      ['Encryption',r.encryption,'Authenticated payload encryption.'],
      ['Key derivation',r.kdf,`${r.pbkdf2_iterations.toLocaleString()} iterations.`],
      ['Payload format',`v${r.version}`,`${r.compression} compression.`],
      ['Integrity',r.integrity,'Password and content are never displayed.'],
      ['Hidden payload',fmt(r.payload_bytes),`${r.embedded_bits.toLocaleString()} embedded bits.`],
      ['Capacity use',r.capacity_utilization_percent.toFixed(2)+'%',`${r.available_embedding_bits.toLocaleString()} available sample positions.`],
      ['Salt',`${r.salt_bytes} bytes`,r.salt_randomized?'Random salt present.':'No salt metadata.'],
      ['Sample changes',r.comparison_available?r.sample_modification_percent.toFixed(3)+'%':'Add the original audio to compare.','Statistical indicators are not proof of detectability.']
    ];
    items.forEach(([title,value,help])=>grid.append(metricCard(title,value,help)));
    $('#lsbSummary').textContent=`Encoded LSBs: ${r.lsb_zero_percent.toFixed(2)}% zero / ${r.lsb_one_percent.toFixed(2)}% one`+(r.comparison_available?` · LSB distribution change: ${r.lsb_histogram_delta_percent.map(v=>v.toFixed(3)+'%').join(' / ')}`:'');
    drawSecurityChart(r.sample_histogram);grid.hidden=false;out.textContent='Analysis complete. No passwords, keys, or payload contents were read.';toast('Security analysis complete.');
  }catch(err){out.textContent='';const d=document.createElement('div');d.className='bad';d.textContent=err.message;out.append(d)}
  finally{btn.disabled=false}
};
addEventListener('resize',()=>{if(!$('#securityMetrics').hidden){const canvas=$('#securityChart');if(canvas.dataset.samples)drawSecurityChart(JSON.parse(canvas.dataset.samples))}});

/* ---------- settings (saved in this browser) ---------- */
const DEF={compression:6,plen:20,verify:true,timeout:120,inc:false};
let S={...DEF};try{S={...DEF,...JSON.parse(localStorage.getItem('astg_settings')||'{}')}}catch{}
[['#sComp',[1,6,9]],['#sLen',[8,12,16,20,24,32]],['#sTime',[15,30,60,120,180,300]]].forEach(([id,v])=>$(id).innerHTML=v.map(n=>`<option>${n}</option>`).join(''));
function loadS(){$('#sComp').value=S.compression;$('#sLen').value=S.plen;$('#sTime').value=S.timeout;$('#sVer').checked=S.verify;$('#sInc').checked=S.inc}
loadS();
$('#sSave').onclick=()=>{S={compression:+$('#sComp').value,plen:+$('#sLen').value,timeout:+$('#sTime').value,verify:$('#sVer').checked,inc:$('#sInc').checked};localStorage.setItem('astg_settings',JSON.stringify(S));gauge();toast('Settings saved.')};
$('#sReset').onclick=()=>{S={...DEF};localStorage.removeItem('astg_settings');loadS();toast('Defaults restored.')};
$('#mailOn').onchange=()=>{const on=$('#mailOn').checked;$('#mailBox').hidden=!on;$('#encGo').textContent=on?'Encrypt, hide and send':'Encrypt and hide'};

/* ---------- dashboard stats (real values from backend) ---------- */
fetch('/api/info').then(r=>r.json()).then(i=>{$('#status').textContent='NOMINAL';
  $('#stats').innerHTML=`<div><b>${(i.pbkdf2/1000)|0}K</b><span>PBKDF2 ROUNDS</span></div><div><b>${i.zlib}</b><span>ZLIB LEVEL</span></div><div><b>v${i.fmt}</b><span>FORMAT</span></div><div><b>${fmt(i.max_payload)}</b><span>MAX PAYLOAD</span></div>`}).catch(()=>{$('#status').textContent='OFFLINE'});

/* ---------- shared UI ---------- */
function dropzone(label,input,nameEl,text,after){
  const set=()=>{const f=input.files;nameEl.textContent=f.length?(f.length>1?f.length+' files selected':f[0].name):text;label.classList.toggle('has',!!f.length);after&&after()};
  input.onchange=set;
  ['dragenter','dragover'].forEach(e=>label.addEventListener(e,ev=>{ev.preventDefault();label.classList.add('over')}));
  ['dragleave','drop'].forEach(e=>label.addEventListener(e,ev=>{ev.preventDefault();label.classList.remove('over')}));
  label.addEventListener('drop',ev=>{input.files=ev.dataTransfer.files;set()});
}
function eye(btn,inp){btn.onclick=()=>{const s=inp.type==='password';inp.type=s?'text':'password';btn.textContent=s?'Hide':'Show'}}
eye($('#eye'),$('#pw'));eye($('#eye2'),$('#pw2'));eye($('#eyeConfirm'),$('#pwConfirm'));
eye($('#batchEye'),$('#batchPassword'));eye($('#batchEyeConfirm'),$('#batchPasswordConfirm'));
function updateStrength(input,barId,textId){const p=input.value,checks=[p.length>=12,p.length>=16,/[a-z]/.test(p)&&/[A-Z]/.test(p),/[0-9]/.test(p),/[^A-Za-z0-9]/.test(p)],score=checks.filter(Boolean).length,names=['Very weak','Weak','Fair','Good','Strong','Strong'];$('#'+barId).style.width=(score*20)+'%';$('#'+textId).textContent=!p?'Minimum 8 characters. Longer and unique is better.':p.length<8?'Too short — use at least 8 characters.':`${names[score]} · ${p.length} characters`;$('#'+barId).parentElement.classList.toggle('warn',p.length<8||score<3)}
$('#pw').oninput=()=>updateStrength($('#pw'),'pwStrengthBar','pwStrengthText');
$('#batchPassword').oninput=()=>updateStrength($('#batchPassword'),'batchStrengthBar','batchStrengthText');
let activeBatchJob='';
function showBatchSelection(){const files=[...$('#batchCovers').files],list=$('#batchSelection');$('#batchCoversName').textContent=files.length?`${files.length} audio file(s) selected`:'Choose PCM WAV, FLAC, AIFF, or MP3 files';list.textContent='';if(!files.length){list.textContent='No audio files selected.';return}files.forEach(f=>{const line=document.createElement('div');line.textContent=`${f.name} · ${fmt(f.size)}`;list.append(line)})}
function renderBatchProgress(detail){if(!detail)return;const live=$('#batchLive');live.textContent='';const counts=document.createElement('p');counts.className='mono';counts.textContent=`${detail.total} total · ${detail.completed} completed · ${detail.failed} failed · ${detail.processing||0} processing · ${detail.pending} pending`;live.append(counts);const list=document.createElement('div');list.className='batch-live-list';(detail.items||[]).forEach(item=>{const row=document.createElement('div');row.className=item.status==='failed'?'bad':item.status==='success'?'ok':'mono';row.textContent=`${item.input}: ${item.status}${item.error?` — ${item.error}`:''}`;list.append(row)});live.append(list)}
$('#batchCovers').onchange=showBatchSelection;
$('#batchFiles').onchange=()=>{$('#batchFilesName').textContent=$('#batchFiles').files.length?`${$('#batchFiles').files.length} file(s) selected`:'Choose files to hide'};
$('#batchOperation').onchange=()=>{const decoding=$('#batchOperation').value==='decode';$('#batchPayload').hidden=decoding;$('#batchConfirmGroup').hidden=decoding;$('#batchStrengthGroup').hidden=decoding;$('#batchEncryption').disabled=decoding;$('#batchCovers').accept=decoding?'.wav,.flac,.aif,.aiff,audio/wav,audio/flac,audio/aiff':'.wav,.flac,.aif,.aiff,.mp3,audio/wav,audio/flac,audio/aiff,audio/mpeg';$('#batchCoversName').textContent=decoding?'Choose PCM WAV, FLAC, or AIFF files':'Choose PCM WAV, FLAC, AIFF, or MP3 files'};
$('#batchOperation').onchange();
$('#batchCancel').onclick=async()=>{if(!activeBatchJob)return;try{await fetch(`/api/jobs/${activeBatchJob}/cancel`,{method:'POST'});$('#batchProgress').querySelector('p').textContent='Cancellation requested; finishing the current file…'}catch{toast('Could not request cancellation.',true)}};
$('#batchForm').onsubmit=async e=>{
  e.preventDefault();const operation=$('#batchOperation').value,covers=[...$('#batchCovers').files],files=[...$('#batchFiles').files],password=$('#batchPassword').value,btn=$('#batchGo'),out=$('#batchOut'),prog=$('#batchProgress');
  if(!covers.length||covers.length>20)return toast('Choose between 1 and 20 PCM WAV, FLAC, or AIFF files.',true);
  if(!password||operation==='encode'&&password.length<8)return toast('Enter a password of at least 8 characters for encoding.',true);
  if(operation==='encode'&&password!==$('#batchPasswordConfirm').value)return toast('The password confirmation does not match.',true);
  if(operation==='encode'&&!$('#batchMessage').value&&!files.length)return toast('Enter a message or choose files to hide.',true);
  const fd=new FormData();fd.append('operation',operation);fd.append('password',password);fd.append('message',$('#batchMessage').value);fd.append('compression',S.compression);fd.append('verify',S.verify);fd.append('encryption',$('#batchEncryption').value);covers.forEach(f=>fd.append('covers',f));files.forEach(f=>fd.append('files',f));
  btn.disabled=true;$('#batchCancel').disabled=true;out.textContent='';$('#batchLive').textContent='';
  try{
    const {job}=await post('/api/batch',fd,p=>bar(prog,Math.round(p*10),`Uploading ${Math.round(p*100)}%`));activeBatchJob=job;$('#batchCancel').disabled=false;
    const state=await poll(job,j=>{bar(prog,j.pct,`${j.stage} · ${j.pct}%`);renderBatchProgress(j.progress_detail)});
    if(state.status==='error')throw Error(state.error);
    const r=state.result,summary=document.createElement('div');summary.className=r.failed?'bad':'ok';summary.textContent=`${r.total} total · ${r.completed} completed · ${r.succeeded} succeeded · ${r.failed} failed · ${r.pending} pending${r.cancelled?' · cancelled':''}`;out.append(summary);
    r.items.forEach(item=>{const row=document.createElement('div');row.className=item.status==='success'?'ok':'bad';row.textContent=`${item.input}: ${item.status==='success'?item.output:item.error}`;out.append(row);(item.downloads||[]).forEach(file=>{const a=document.createElement('a');a.className='btn wide';a.textContent=`Download ${file.name} (${fmt(file.size)})`;a.href=`/api/jobs/${job}/download/out/${encodeURIComponent(file.name)}`;out.append(a)})});
    if(r.archive){const a=document.createElement('a');a.className='btn solid wide';a.textContent='Download successful results (ZIP)';a.href=`/api/jobs/${job}/download/out/${encodeURIComponent(r.archive)}`;out.append(a)}
    if(r.succeeded||r.failed)attachReportActions(out,job);
    await loadHistory();await loadUsageStats();recent();toast(r.failed?'Batch finished with some failures.':'Batch processing complete.',!!r.failed);
  }catch(err){const d=document.createElement('div');d.className='bad';d.textContent=err.message;out.append(d)}
  finally{activeBatchJob='';btn.disabled=false;$('#batchCancel').disabled=true;$('#batchPassword').value='';$('#batchPasswordConfirm').value='';updateStrength($('#batchPassword'),'batchStrengthBar','batchStrengthText')}
};
$('#gen').onclick=()=>{const cs='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*',r=crypto.getRandomValues(new Uint32Array(S.plen));
  $('#pw').value=[...r].map(n=>cs[n%cs.length]).join('');$('#pwConfirm').value=$('#pw').value;$('#pw').type='text';$('#eye').textContent='Hide';updateStrength($('#pw'),'pwStrengthBar','pwStrengthText');toast('Password generated. Save it: it cannot be recovered.')};

/* ---------- encode ---------- */
let capBytes=0,estimateTimer=0,estimateSeq=0,audioDetails='',capacityFits=false;
function gauge(){const raw=new Blob([$('#msg').value]).size+[...$('#encFiles').files].reduce((s,f)=>s+f.size,0),need=raw*1.4,g=$('#gaugeFill');
  if(!capBytes){g.style.width='0';return}const p=Math.min(100,need/capBytes*100);g.style.width=p+'%';g.parentElement.classList.toggle('warn',need>capBytes*1.5);
  $('#cap').textContent=`Capacity: ${fmt(capBytes)} · Payload (before compression): ${fmt(raw)}`}
gauge=()=>{
  const wav=$('#encWav').files[0],g=$('#gaugeFill'),message=$('#msg').value,files=[...$('#encFiles').files],seq=++estimateSeq;
  capacityFits=false;$('#encGo').disabled=true;
  if(!wav||!capBytes){g.style.width='0';return}
  clearTimeout(estimateTimer);
  if(!message&&!files.length){g.style.width='0';g.parentElement.classList.remove('warn');$('#cap').textContent=`Capacity: ${fmt(capBytes)} available${audioDetails}. Enter a message or choose files to estimate.`;return}
  $('#cap').textContent='Calculating exact compressed and encrypted payload size…';
  estimateTimer=setTimeout(async()=>{
    const fd=new FormData();fd.append('message',message);fd.append('compression',S.compression);fd.append('encryption',$('#encEncryption').value);files.forEach(f=>fd.append('files',f));
    try{const r=await post('/api/estimate',fd);if(seq!==estimateSeq)return;const need=r.encrypted_bytes,remaining=capBytes-need,pct=need/capBytes*100;capacityFits=remaining>=0;$('#encGo').disabled=!capacityFits;g.style.width=Math.min(100,pct)+'%';g.parentElement.classList.toggle('warn',!capacityFits);$('#cap').textContent=`Available: ${fmt(capBytes)}${audioDetails} · Encrypted payload: ${fmt(need)} · ${remaining>=0?fmt(remaining)+' remaining':'INSUFFICIENT by '+fmt(-remaining)} · ${pct.toFixed(2)}% used`}
    catch(err){if(seq===estimateSeq){$('#cap').textContent=err.message;$('#encGo').disabled=true}}
  },550)
};
dropzone($('#encDrop'),$('#encWav'),$('#encWavName'),'Drop a WAV, FLAC, AIFF, or MP3 file or click to browse',async()=>{
  const f=$('#encWav').files[0],status=$('#encAudioStatus');capBytes=0;audioDetails='';capacityFits=false;$('#encGo').disabled=true;status.hidden=true;status.textContent='';if(!f)return;const isMp3=f.name.toLowerCase().endsWith('.mp3');if(isMp3){status.hidden=false;status.textContent='MP3 detected · decoding locally to temporary PCM WAV…'}$('#cap').textContent=isMp3?'Converting MP3 and checking capacity…':'Reading audio…';
  const fd=new FormData();fd.append('audio',f);
  try{const j=await post('/api/capacity',fd);capBytes=j.capacity;audioDetails=` · ${j.channels} ch, ${j.rate} Hz, ${j.bits}-bit`;if(isMp3){status.textContent=`MP3 ready · decoded to ${j.channels}-channel ${j.rate} Hz PCM WAV for encoding.`}gauge()}catch(e){status.hidden=false;status.textContent=e.message;$('#cap').textContent=e.message;toast(e.message,true)}});
dropzone($('#encFiles').parentElement,$('#encFiles'),$('#encFilesName'),'Choose one or more files',gauge);
$('#msg').oninput=gauge;
$('#encEncryption').onchange=gauge;

$('#encForm').onsubmit=async e=>{e.preventDefault();
  const wav=$('#encWav').files[0],btn=$('#encGo'),out=$('#encOut'),pb=$('#encProg'),isMp3=wav?.name.toLowerCase().endsWith('.mp3');out.textContent='';
  if(!wav)return toast('Select a PCM WAV, FLAC, AIFF, or MP3 cover file.',true);
  if(!$('#msg').value&&!$('#encFiles').files.length)return toast('Enter a message or choose files.',true);
  if($('#pw').value.length<8)return toast('Password needs at least 8 characters.',true);
  if($('#pw').value!==$('#pwConfirm').value)return toast('The password confirmation does not match.',true);
  if($('#mailOn').checked&&!($('#mTo').value&&$('#mFrom').value&&$('#mPw').value))return toast('Fill the recipient, your Gmail and the app password.',true);
  const fd=new FormData();fd.append('audio',wav);fd.append('password',$('#pw').value);fd.append('message',$('#msg').value);
  [...$('#encFiles').files].forEach(f=>fd.append('files',f));
  fd.append('compression',S.compression);fd.append('verify',S.verify);fd.append('encryption',$('#encEncryption').value);fd.append('timeout',S.timeout);fd.append('include_password',S.inc);
  if($('#mailOn').checked){fd.append('send','true');fd.append('recipient',$('#mTo').value);fd.append('gmail',$('#mFrom').value);fd.append('app_password',$('#mPw').value);fd.append('subject',$('#mSub').value||'Encoded audio file');fd.append('body',$('#mBody').value)}
  btn.disabled=true;
  try{
    const {job}=await post('/api/encode',fd,p=>bar(pb,Math.round(p*10),`Uploading ${Math.round(p*100)}%`));
    const j=await poll(job,j=>bar(pb,j.pct,`${j.stage} · ${j.pct}%`));
    if(j.status==='error')throw Error(j.error);
    out.innerHTML=`<div class="ok">${isMp3?'MP3 decoded to temporary PCM WAV. ':''}${j.result.encryption} (payload v${j.result.payload_version}) authenticated encryption completed. Output size ${fmt(j.result.size)}. Share the password separately.</div>`;
    const a=document.createElement('a');a.className='btn solid wide';a.textContent='Download '+j.result.file;a.href=`/api/jobs/${job}/download/out/${encodeURIComponent(j.result.file)}`;out.append(a);
    const em=j.result.email;if(em){const d=document.createElement('div');d.className=em==='sent'?'ok':'bad';d.textContent=em==='sent'?'Email sent to '+$('#mTo').value+'.':'Email failed:\n'+j.result.email_error+'\nThe encoded file is still available to download.';out.append(d);$('#mPw').value=''}
    attachReportActions(out,job);
    log('Encoded',wav.name,true);toast(em==='failed'?'Encoded, but the email failed.':'Encoding complete.',em==='failed');
  }catch(err){out.innerHTML='';const d=document.createElement('div');d.className='bad';d.textContent=err.message;out.append(d);pb.hidden=true;log('Encode',wav.name,false)}
  finally{btn.disabled=!capacityFits;$('#pw').value='';$('#pwConfirm').value='';updateStrength($('#pw'),'pwStrengthBar','pwStrengthText')}};

/* ---------- decode ---------- */
dropzone($('#decDrop'),$('#decWav'),$('#decWavName'),'Drop the encoded WAV, FLAC, or AIFF file or click to browse');
$('#decForm').onsubmit=async e=>{e.preventDefault();
  const wav=$('#decWav').files[0],btn=$('#decGo'),out=$('#decOut'),pb=$('#decProg');
  if(!wav||!$('#pw2').value)return toast('Select encoded audio and enter the password.',true);
  const fd=new FormData();fd.append('audio',wav);fd.append('password',$('#pw2').value);btn.disabled=true;out.textContent='';
  try{
    const {job}=await post('/api/decode',fd,p=>bar(pb,Math.round(p*10),`Uploading ${Math.round(p*100)}%`));
    const j=await poll(job,j=>bar(pb,j.pct,`${j.stage==='Embedding bits'?'Extracting bits':j.stage} · ${j.pct}%`));
    if(j.status==='error')throw Error(j.error);
    const r=j.result,algorithm=r.payload_version===7?'AES-256-GCM (payload v7)':'Fernet (payload v'+r.payload_version+')';out.innerHTML=`<div class="${r.integrity_ok?'ok':'bad'}">${algorithm} · ${r.integrity_ok?'Authentication and SHA-256 integrity checks passed.':'Integrity check failed for some data.'}</div>`;
    r.notes.forEach(n=>{const d=document.createElement('div');d.className='bad';d.textContent=n;out.append(d)});
    if(r.text!==null){const h=document.createElement('h3');h.textContent='Hidden message';const m=document.createElement('div');m.className='msg';m.textContent=r.text;out.append(h,m)}
    r.files.forEach(f=>{const a=document.createElement('a');a.className='btn wide';a.textContent=`Download ${f.name} (${fmt(f.size)})`;a.href=`/api/jobs/${job}/download/decoded/${encodeURIComponent(f.name)}`;out.append(a)});
    if(r.text===null&&!r.files.length&&r.integrity_ok)out.append('No content found.');
    attachReportActions(out,job);
    log('Decoded',wav.name,r.integrity_ok);toast('Extraction complete.');
  }catch(err){out.innerHTML='';const d=document.createElement('div');d.className='bad';d.textContent=err.message;out.append(d);pb.hidden=true;log('Decode',wav.name,false)}
  finally{btn.disabled=false;$('#pw2').value=''}};

/* ---------- independent transform-domain digital watermark ---------- */
dropzone($('#watermarkAudio').parentElement,$('#watermarkAudio'),$('#watermarkAudioName'),'Choose source audio');
dropzone($('#watermarkCheckAudio').parentElement,$('#watermarkCheckAudio'),$('#watermarkCheckAudioName'),'Choose audio to check');
$('#watermarkEmbedForm').onsubmit=async e=>{
  e.preventDefault();
  const audio=$('#watermarkAudio').files[0],btn=$('#watermarkEmbedGo'),out=$('#watermarkEmbedOut'),prog=$('#watermarkEmbedProgress');
  if(!audio)return toast('Choose PCM WAV, FLAC, or AIFF audio.',true);
  const fd=new FormData();fd.append('audio',audio);fd.append('owner',$('#watermarkOwner').value.trim());
  fd.append('copyright_info',$('#watermarkCopyright').value.trim());fd.append('project_id',$('#watermarkProject').value.trim());
  btn.disabled=true;out.textContent='';
  try{
    const {job}=await post('/api/watermark/embed',fd,p=>bar(prog,Math.max(5,Math.round(p*95)),`Uploading ${Math.round(p*100)}%`));
    const state=await poll(job,j=>bar(prog,j.pct,`${j.stage} · ${j.pct}%`));
    if(state.status==='error')throw Error(state.error||'Watermark embedding failed.');
    const status=document.createElement('div');status.className='ok';status.textContent='Watermark Embedded Successfully. Metadata and CRC32 check passed; this does not authenticate ownership.';out.append(status);
    const details=state.result.metadata;const when=document.createElement('p');when.className='mono';when.textContent=`Timestamp: ${details.timestamp}`;out.append(when);
    const quality=state.result.quality||{},audioInfo=state.result.audio||{},metrics=document.createElement('p');metrics.className='mono';
    const snr=Number.isFinite(quality.snr_db)?`${quality.snr_db.toFixed(2)} dB`:'Not Available';
    metrics.textContent=`${audioInfo.format||'Audio'} · ${audioInfo.sample_rate||'?' } Hz · ${audioInfo.channels||'?'} channel(s) · ${Number(audioInfo.duration||0).toFixed(2)} s · SNR ${snr} · ${quality.original_size_bytes??'?'} → ${quality.watermarked_size_bytes??'?'} bytes`;
    out.append(metrics);
    const link=document.createElement('a');link.className='btn solid wide';link.textContent='Download '+state.result.file;
    link.href=`/api/jobs/${job}/download/out/${encodeURIComponent(state.result.file)}`;out.append(link);
    toast('Watermark embedded.');
  }catch(err){out.textContent='';const message=document.createElement('div');message.className='bad';message.textContent=err.message;out.append(message);prog.hidden=true}
  finally{btn.disabled=false}
};
async function checkWatermark(mode){
  const audio=$('#watermarkCheckAudio').files[0],extractBtn=$('#watermarkExtractGo'),verifyBtn=$('#watermarkVerifyGo'),out=$('#watermarkCheckOut'),prog=$('#watermarkCheckProgress');
  if(!audio)return toast('Choose a watermarked audio file first.',true);
  extractBtn.disabled=verifyBtn.disabled=true;out.textContent='';
  const fd=new FormData();fd.append('audio',audio);
  try{
    const result=await post(`/api/watermark/${mode}`,fd,p=>bar(prog,Math.max(5,Math.round(p*95)),`Uploading ${Math.round(p*100)}%`));
    bar(prog,100,'Watermark check complete');
    const status=document.createElement('div');status.className=result.status==='valid'?'ok':'bad';
    status.textContent=result.status==='valid'?'Watermark Detected and CRC32 integrity check passed. This does not authenticate ownership.':result.status==='invalid'?(result.error||'Watermark Data Corrupted.'):'Watermark Not Found.';out.append(status);
    if(result.synchronization){const sync=document.createElement('p');sync.className='mono';sync.textContent=`Resampling synchronization recovered watermark: source rate ${result.synchronization.detected_source_rate_hz} Hz; input rate ${result.synchronization.input_rate_hz} Hz.`;out.append(sync)}
    if(result.status==='valid'&&result.metadata){
      const table=document.createElement('dl');table.className='watermark-metadata';
      for(const [label,value] of [['Owner',result.metadata.owner],['Copyright',result.metadata.copyright],['Project ID',result.metadata.project_id],['Timestamp',result.metadata.timestamp]]){
        const row=document.createElement('div'),term=document.createElement('dt'),detail=document.createElement('dd');term.textContent=label;detail.textContent=value;row.append(term,detail);table.append(row)
      }
      out.append(table);
    }
    toast(result.status==='valid'?'Watermark detected and checksum passed.':result.status==='invalid'?'Watermark data failed verification.':'Watermark not found.',result.status!=='valid');
  }catch(err){const message=document.createElement('div');message.className='bad';message.textContent=err.message;out.append(message);prog.hidden=true}
  finally{extractBtn.disabled=verifyBtn.disabled=false}
}
$('#watermarkExtractGo').onclick=()=>checkWatermark('extract');
$('#watermarkVerifyGo').onclick=()=>checkWatermark('verify');
