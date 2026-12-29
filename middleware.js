import { next } from '@vercel/functions';
export const config = { runtime: 'nodejs' };
const allowed = new Set(['ifa-ss@balanz.com']);
const A='__Host-cop-access', R='__Host-cop-refresh';
const headers={'Cache-Control':'private, no-store, max-age=0','Referrer-Policy':'same-origin','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY'};
function cookie(name,value,age){return name+'='+encodeURIComponent(value)+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+age}
function getCookie(req,name){try{return decodeURIComponent((req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)||'')}catch{return ''}}
function redirect(path,session,clear=false){const h=new Headers({...headers,Location:path});if(clear){h.append('Set-Cookie',cookie(A,'',0));h.append('Set-Cookie',cookie(R,'',0))}if(session){h.append('Set-Cookie',cookie(A,session.access_token,Math.max(1,Number(session.expires_in)||3600)));h.append('Set-Cookie',cookie(R,session.refresh_token,30*86400))}return new Response(null,{status:303,headers:h})}
function login(error='',status=200){return new Response('<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Acceso | Costo de oportunidad</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#020617;color:#f1f5f9;font:16px system-ui}main{width:min(420px,92vw);padding:32px;border:1px solid #334155;border-radius:18px;background:#0f172a}h1{margin:12px 0}p{color:#94a3b8}label{display:block;margin-top:16px}input,button{width:100%;padding:12px;margin-top:8px;border-radius:8px;font:inherit}input{background:#020617;border:1px solid #475569;color:white}button{border:0;background:#34d399;color:#052e25;font-weight:700;margin-top:24px;cursor:pointer}.error{color:#fca5a5}</style><main><strong style="color:#34d399">TEAM SPROVIERO</strong><h1>Costo de oportunidad</h1><p>Ingresá con tu usuario y contraseña.</p><form method="post" action="/login"><label>Correo<input type="email" name="email" autocomplete="username" required></label><label>Contraseña<input type="password" name="password" autocomplete="current-password" required></label><button>Iniciar sesión</button></form><p class="error">'+error+'</p></main></html>',{status,headers:{...headers,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}})}
function permitted(user){return !!user?.email_confirmed_at && allowed.has(String(user.email||'').toLowerCase())}
async function auth(path,token,body){const url=process.env.SUPABASE_URL?.trim(),key=process.env.SUPABASE_PUBLISHABLE_KEY?.trim();if(!url||!key)throw Error('missing config');return fetch(url.replace(/\/$/,'')+'/auth/v1/'+path,{method:body?'POST':'GET',headers:{apikey:key,...(token?{Authorization:'Bearer '+token}:{}),...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{}),cache:'no-store',signal:AbortSignal.timeout(8000)})}
async function user(token){if(!token)return null;const r=await auth('user',token);if(r.status===401||r.status===403){console.warn('cop-auth: user validation rejected',r.status);return null}if(!r.ok)throw Error('auth unavailable');return r.json()}
async function session(grant,body){const r=await auth('token?grant_type='+grant,null,body);if(!r.ok){let code='unknown';try{const e=await r.json();if(typeof e.error_code==='string'&&/^[a-z_]{1,64}$/.test(e.error_code))code=e.error_code}catch{}console.warn('cop-auth: token rejected',grant,r.status,code);if(r.status===429)throw Error('rate_limited');if(r.status>=500||r.status===401||r.status===403||r.status===404)throw Error('configuration');if(grant==='password'&&code==='email_not_confirmed')throw Error('email_not_confirmed');return null}const s=await r.json();if(!s.access_token||!s.refresh_token)throw Error('session_invalid');const verified=await user(s.access_token);if(!verified)throw Error('session_invalid');if(!permitted(verified)){console.warn('cop-auth: user policy rejected',{allowed:allowed.has(String(verified.email||'').toLowerCase()),confirmed:!!verified.email_confirmed_at});throw Error('access_policy')}return s}
export default async function middleware(req){
 const url=new URL(req.url),p=url.pathname,method=req.method;
 if(p==='/estado.json'&&(method==='GET'||method==='HEAD'))return next();
 const page=p==='/'||p==='/index.html'||p==='/index'||p==='/login';
 try{
  if(p==='/logout'||(p==='/login'&&method==='POST')){
   const origin=req.headers.get('origin'),site=req.headers.get('sec-fetch-site');
   const sameOrigin=site==='same-origin'||(!site&&origin===url.origin);
   if(method!=='POST'||!sameOrigin)return new Response('Forbidden',{status:403,headers});
   if(p==='/logout'){const t=getCookie(req,A);if(t){try{await auth('logout?scope=local',t,{})}catch{}}return redirect('/login',null,true)}
   const f=await req.formData(),email=String(f.get('email')||'').trim().toLowerCase(),password=String(f.get('password')||'');
   if(!allowed.has(email)||!password||password.length>4096){console.warn('cop-auth: login form rejected');return login('Correo no habilitado o datos incompletos.',401)}
   try{const s=await session('password',{email,password});return s?redirect('/',s):login('Supabase rechazó el inicio de sesión. Revisá el correo y la contraseña.',401)}catch(e){const messages={configuration:'No se pudo autenticar con la configuración de Supabase. Revisar las variables en Vercel.',rate_limited:'Demasiados intentos. Probá más tarde.',email_not_confirmed:'El correo requiere confirmación en Supabase.',access_policy:'La cuenta no cumple los permisos de acceso de Costo de oportunidad.',session_invalid:'No se pudo verificar la sesión con Supabase.'};console.warn('cop-auth: login failed',Object.hasOwn(messages,e.message)?e.message:'unexpected');return login(messages[e.message]||'No se pudo conectar con Supabase.',503)}
  }
  if(method!=='GET'&&method!=='HEAD')return new Response('Method not allowed',{status:405,headers});
  const u=await user(getCookie(req,A));
  if(permitted(u)){if(p==='/login')return redirect('/');return next({headers});}
  if(page){const refresh=getCookie(req,R);if(refresh){const s=await session('refresh_token',{refresh_token:refresh});if(s)return redirect('/',s)}return p==='/login'?login():redirect('/login',null,true)}
  return new Response('Authentication required',{status:401,headers});
 }catch{return new Response('Servicio de autenticación temporalmente no disponible.',{status:503,headers})}
}
