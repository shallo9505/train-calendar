// Cloudflare Worker: GitHub App user authorization + train-calendar backup.
const enc=new TextEncoder(),dec=new TextDecoder();
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers}});
const cookies=req=>Object.fromEntries((req.headers.get('cookie')||'').split(';').filter(Boolean).map(v=>{const i=v.indexOf('=');return[v.slice(0,i).trim(),v.slice(i+1)]}));
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
async function key(env){return crypto.subtle.importKey('raw',await crypto.subtle.digest('SHA-256',enc.encode(env.SESSION_SECRET)),'AES-GCM',false,['encrypt','decrypt'])}
async function seal(value,env){const iv=crypto.getRandomValues(new Uint8Array(12)),body=await crypto.subtle.encrypt({name:'AES-GCM',iv},await key(env),enc.encode(JSON.stringify(value)));return b64(iv)+'.'+b64(body)}
async function unseal(value,env){try{const [iv,body]=value.split('.');return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(iv)},await key(env),unb64(body))))}catch{return null}}
const cookie=(name,value,maxAge=604800)=>`${name}=${value}; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=${maxAge}`;
const clear=name=>cookie(name,'',0);
const callback=env=>new URL('/auth/callback',env.WORKER_ORIGIN).toString();
const site=env=>({id:'train-calendar',origin:env.TRAIN_ORIGIN,repo:env.TRAIN_REPO,path:'backups/train-calendar.json'});
const cors=(env,origin)=>({'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Credentials':'true','Access-Control-Allow-Methods':'GET,PUT,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type','Vary':'Origin'});
async function github(path,token,init={}){return fetch('https://api.github.com'+path,{...init,headers:{Accept:'application/vnd.github+json',Authorization:`Bearer ${token}`,'X-GitHub-Api-Version':'2022-11-28','User-Agent':'personal-backup-auth',...(init.headers||{})}})}
async function exchange(body,env){const r=await fetch('https://github.com/login/oauth/access_token',{method:'POST',headers:{Accept:'application/json','Content-Type':'application/json'},body:JSON.stringify({client_id:env.GITHUB_CLIENT_ID,client_secret:env.GITHUB_CLIENT_SECRET,...body})});const out=await r.json();if(!out.access_token)throw Error('GitHub 인증 토큰을 받지 못했습니다.');return out}
async function auth(req,env){let s=await unseal(cookies(req).backup_session||'',env);if(!s)return null;if(s.exp&&s.exp<Date.now()+60000){if(!s.refresh||!s.refreshExp||s.refreshExp<Date.now())return null;const t=await exchange({grant_type:'refresh_token',refresh_token:s.refresh},env);s={...s,token:t.access_token,exp:Date.now()+(t.expires_in||28800)*1000,refresh:t.refresh_token||s.refresh,refreshExp:Date.now()+(t.refresh_token_expires_in||0)*1000};}const me=await github('/user',s.token);if(!me.ok)return null;const user=await me.json();if(user.login.toLowerCase()!==env.ALLOWED_GITHUB_LOGIN.toLowerCase())return null;return {...s,login:user.login}}
function sessionCookie(s,env){return cookie('backup_session',s._sealed||'',604800)}
export default {async fetch(req,env){try{
 if(!env.GITHUB_CLIENT_ID||!env.GITHUB_CLIENT_SECRET||!env.SESSION_SECRET||!env.TRAIN_ORIGIN||!env.TRAIN_REPO||!env.WORKER_ORIGIN) return json({error:'Worker configuration is incomplete'},503);
 const u=new URL(req.url),s=site(env),origin=req.headers.get('Origin');
 if(req.method==='OPTIONS'){if(origin!==s.origin)return new Response(null,{status:403});return new Response(null,{status:204,headers:cors(env,origin)})}
 if(u.pathname==='/auth/login'){
  const returnTo=u.searchParams.get('return')||s.origin+'/train-calendar/';if(!returnTo.startsWith(s.origin+'/train-calendar/'))return json({error:'Invalid return URL'},400);
  const state=crypto.randomUUID(),sealed=await seal({state,returnTo,exp:Date.now()+600000},env),a=new URL('https://github.com/login/oauth/authorize');a.searchParams.set('client_id',env.GITHUB_CLIENT_ID);a.searchParams.set('redirect_uri',callback(env));a.searchParams.set('state',state);return new Response(null,{status:302,headers:{Location:a.toString(),'Set-Cookie':cookie('backup_state',sealed,600)}});
 }
 if(u.pathname==='/auth/callback'){
  const state=await unseal(cookies(req).backup_state||'',env);if(!state||state.exp<Date.now()||state.state!==u.searchParams.get('state'))return json({error:'OAuth state validation failed'},403);
  const t=await exchange({code:u.searchParams.get('code'),redirect_uri:callback(env)},env),me=await github('/user',t.access_token);if(!me.ok)return json({error:'GitHub identity check failed'},403);const user=await me.json();if(user.login.toLowerCase()!==env.ALLOWED_GITHUB_LOGIN.toLowerCase())return json({error:'This GitHub account is not allowed'},403);
  const sealed=await seal({token:t.access_token,exp:Date.now()+(t.expires_in||28800)*1000,refresh:t.refresh_token,refreshExp:Date.now()+(t.refresh_token_expires_in||0)*1000},env);return new Response(null,{status:302,headers:{Location:state.returnTo,'Set-Cookie':cookie('backup_session',sealed,604800)}});
 }
 if(!u.pathname.startsWith('/api/'))return json({service:'personal-backup-auth',status:'ready'});
 if(origin!==s.origin)return json({error:'Origin not allowed'},403);const h=cors(env,origin);
 if(u.pathname==='/api/train-calendar/logout'&&req.method==='POST')return json({ok:true},200,{...h,'Set-Cookie':clear('backup_session')});
 const a=await auth(req,env);if(!a)return json({error:'GitHub login required'},401,h);
 if(u.pathname==='/api/train-calendar/me'&&req.method==='GET')return json({login:a.login},200,h);
 if(u.pathname!=='/api/train-calendar/backup')return json({error:'Not found'},404,h);
 const path=`/repos/${s.repo}/contents/${s.path}`;
 if(req.method==='GET'){const r=await github(path,a.token);if(r.status===404)return json({error:'No backup found'},404,h);if(!r.ok)return json({error:'GitHub read failed'},r.status,h);const v=await r.json(),raw=atob(v.content.replace(/\s/g,''));return new Response(raw,{headers:{...h,'content-type':'application/json; charset=utf-8','cache-control':'no-store'}})}
 if(req.method==='PUT'){const body=await req.text();if(body.length>1000000)return json({error:'Backup too large'},413,h);let data;try{data=JSON.parse(body)}catch{return json({error:'Bad JSON'},400,h)}if(data.format!=='train-calendar'||data.version!==1)return json({error:'Unknown backup format'},422,h);const old=await github(path,a.token),sha=old.ok?(await old.json()).sha:null;if(!old.ok&&old.status!==404)return json({error:'GitHub inspection failed'},old.status,h);const content=btoa(Array.from(enc.encode(body),b=>String.fromCharCode(b)).join(''));const r=await github(path,a.token,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:'Update train calendar backup',content,...(sha?{sha}:{})})});if(!r.ok)return json({error:'GitHub write failed',detail:(await r.text()).slice(0,180)},r.status,h);return json({ok:true,updatedAt:new Date().toISOString()},200,h)}
 return json({error:'Method not allowed'},405,h);
}catch(e){return json({error:String(e?.message||e)},500)}}};

