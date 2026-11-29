"""DKFL prototype server. Deploy behind HTTPS reverse proxy; persistent DB required."""
import os, sqlite3, json, secrets, hashlib, hmac, time, pathlib, re
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlparse
from contextlib import contextmanager
from sales_rules import validate as validate_sales
from integrated import build as integrated_build, report as integrated_report, getrows as erp_dashboard_rows
from urllib.parse import parse_qs
from purchase_rules import validate as validate_purchase
import base64,binascii,threading
import alerts,passkeys,recovery,performance,mail_service,workflow,erp_dashboard
from collections import deque
ROOT=pathlib.Path(__file__).resolve().parent
DB=pathlib.Path(os.getenv('DKFL_DB',str(ROOT/'farm.db'))); DB.parent.mkdir(parents=True,exist_ok=True)
SCHEMA=json.loads((ROOT/'schema.json').read_text()); MOD={m['key']:m for m in SCHEMA}
ROLES=['owner','hr','kitchen','organic','spawn','compost','button','oyster_compost','oyster','sales','purchase']
@contextmanager
def db():
 c=sqlite3.connect(DB,timeout=15); c.row_factory=sqlite3.Row
 try:
  with c: yield c
 finally: c.close()
def hashpw(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),310000).hex()
def init():
 with db() as c:
  c.execute('PRAGMA journal_mode=WAL')
  c.executescript('''CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, role TEXT NOT NULL, salt TEXT NOT NULL, pw TEXT NOT NULL, must_change INTEGER DEFAULT 1); CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY,name TEXT,expires INTEGER); CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY,module TEXT,data TEXT,author TEXT,updated TEXT); CREATE TABLE IF NOT EXISTS cancelled (id TEXT PRIMARY KEY,module TEXT,data TEXT,author TEXT,updated TEXT,cancelled_by TEXT,cancelled_at TEXT DEFAULT CURRENT_TIMESTAMP,reason TEXT); CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP, actor TEXT, action TEXT, module TEXT, record_id TEXT, detail TEXT);''')
  alerts.init(c); passkeys.init(c); recovery.init(c); performance.init(c); mail_service.init(c); workflow.init(c)
  reset_pw=os.getenv('DKFL_OWNER_RESET_PASSWORD','')
  if reset_pw and not 12<=len(reset_pw)<=256:
   raise ValueError('DKFL_OWNER_RESET_PASSWORD must contain 12–256 characters')
  c.execute('CREATE TABLE IF NOT EXISTS owner_reset_history (salt TEXT NOT NULL, digest TEXT NOT NULL)')
  if not c.execute('SELECT 1 FROM users LIMIT 1').fetchone():
   pw=reset_pw or secrets.token_urlsafe(12); salt=secrets.token_hex(16)
   c.execute('INSERT INTO users VALUES(?,?,?,?,1)',('owner','owner',salt,hashpw(pw,salt)))
   if not reset_pw:
    print('INITIAL PASSWORDS — save securely; change on first login.',flush=True)
    print(f'owner: {pw}',flush=True)
  if reset_pw:
   # A hosting-account administrator can authorize one reset per secret per database.
   # No HTTP reset endpoint, no hardcoded password, no reset password in logs.
   if not any(hmac.compare_digest(hashpw(reset_pw,r['salt']),r['digest']) for r in c.execute('SELECT salt,digest FROM owner_reset_history')):
    if not c.execute("SELECT 1 FROM users WHERE name='owner' AND role='owner'").fetchone():
     raise ValueError('Owner account not found; reset not applied')
    salt=secrets.token_hex(16)
    c.execute("UPDATE users SET salt=?,pw=?,must_change=1 WHERE name='owner' AND role='owner'",(salt,hashpw(reset_pw,salt)))
    c.execute("DELETE FROM sessions WHERE name='owner'")
    c.execute("DELETE FROM otp WHERE name='owner'")
    c.execute("DELETE FROM passkey_challenges WHERE name='owner'")
    marker_salt=secrets.token_hex(16)
    c.execute('INSERT INTO owner_reset_history VALUES(?,?)',(marker_salt,hashpw(reset_pw,marker_salt)))
    c.execute('INSERT INTO audit(actor,action,module,record_id,detail) VALUES(?,?,?,?,?)',('hosting-admin','owner_password_reset','security','owner',''))
    print('DKFL owner password reset applied. Sign in and change the password.',flush=True)

def allowed(role,m,data=None):
 if m not in MOD: return False
 if role=='owner': return True
 if m=='harvest': return role in ('button','oyster') and (data is None or data.get('crop','').lower()==role)
 if m=='employees': return role=='hr' or (data is not None and data.get('department')==role)
 return MOD[m]['role']==role

def clean(module,data):
 if not isinstance(data,dict): raise ValueError('Invalid record')
 out={}
 for field in MOD[module]['fields']:
  k=field['key']; v=data.get(k,''); typ=field['type']
  if v is None or v=='': continue
  if typ=='number':
   import math
   v=float(v)
   if not math.isfinite(v) or (v<0 and k not in ('air','temp')): raise ValueError('Invalid numeric value: '+k)
   if k in ('rh','moisture','casingmoist','nitrogen','carbon') and v>100: raise ValueError('Percentage cannot exceed 100')
  elif typ=='attachment':
   v=str(v); match=re.fullmatch(r'data:(image/jpeg|image/png|application/pdf);base64,([A-Za-z0-9+/=]+)',v)
   if not match:raise ValueError('Invalid attachment type')
   try: raw=base64.b64decode(match[2],validate=True)
   except binascii.Error:raise ValueError('Invalid attachment')
   if len(raw)>1048576 or not raw.startswith({'image/jpeg':b'\xff\xd8\xff','image/png':b'\x89PNG\r\n\x1a\n','application/pdf':b'%PDF-'}[match[1]]):raise ValueError('Invalid attachment or exceeds 1 MB')
  else:
   v=str(v)
   if len(v)>4000: raise ValueError('Text too long')
   if typ=='select' and v not in field['options']: raise ValueError('Invalid option: '+k)
   if typ=='time' and not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',v): raise ValueError('Invalid time')
   if typ=='date':
    import datetime
    datetime.date.fromisoformat(v)
  out[k]=v
 if module=='employees' and not all(out.get(k) for k in ('employee','name','department','status')): raise ValueError('Employee ID, name, department and status required')
 if module.startswith('attendance_') and not all(out.get(k) for k in ('employee','status')): raise ValueError('Employee and attendance status required')
 if module.startswith('attendance_') and out.get('overtime',0)>24: raise ValueError('Overtime must be 0–24 hours')
 for field in MOD[module]['fields']:
  if field.get('required') and (field['key'] not in out or out[field['key']]==''): raise ValueError('Required: '+field['en'])
 if module in ('spawning','oyster_spawning') and out.get('compostkg',0)<=0: raise ValueError('Compost weight must be positive')
 if module=='hr_leave' and out['to']<out['from']: raise ValueError('Leave end before start')
 if not out.get('date'): raise ValueError('Date required')
 if module in ('button','oyster','harvest') and not out.get('room'): raise ValueError('Room required')
 if module in ('mix','phase1','phase2','spawn','button','oyster','harvest') and not out.get('batch'): raise ValueError('Batch required')
 if module=='harvest' and (not out.get('crop') or not out.get('flush') or 'kg' not in out): raise ValueError('Crop, flush and harvest required')
 if module=='harvest' and out.get('crop')=='Button' and int(out['room'])>6: raise ValueError('Button rooms are 1–6')
 if module=='sales' and (not out.get('customer') or not out.get('kind')): raise ValueError('Customer and transaction type required')
 if module=='materials' and (not out.get('material') or not out.get('movement') or 'kg' not in out): raise ValueError('Material, movement and quantity required')
 if module=='stock' and (not out.get('crop') or not out.get('movement') or 'kg' not in out): raise ValueError('Item, movement and quantity required')
 if module=='expenses' and (not out.get('category') or 'amount' not in out): raise ValueError('Category and amount required')
 return out
LOGIN_FAILURES={}
LOGIN_LOCK=threading.Lock()
GLOBAL_ATTEMPTS=deque()
def permit_login(name,ip,now):
 with LOGIN_LOCK:
  while GLOBAL_ATTEMPTS and GLOBAL_ATTEMPTS[0]<=now-60:GLOBAL_ATTEMPTS.popleft()
  for k,ts in list(LOGIN_FAILURES.items()):
   fresh=[t for t in ts if t>now-300]
   if fresh:LOGIN_FAILURES[k]=fresh
   else:LOGIN_FAILURES.pop(k,None)
  keys=(('name',name),('ip',ip))
  if len(GLOBAL_ATTEMPTS)>=120 or any(len(LOGIN_FAILURES.get(k,[]))>=limit for k,limit in zip(keys,(5,60))):return False
  GLOBAL_ATTEMPTS.append(now)
  for k in keys:LOGIN_FAILURES.setdefault(k,[]).append(now)
  return True


def patched_index():
 text=(ROOT/'index.html').read_text(encoding='utf-8')
 text=text.replace("$('logout').onclick=async()=>{const b=$('logout');b.disabled=true;try{if(!offline){await api('logout',{});window.location.replace('/');return}user=null;records=[];page='dashboard';clearMsg();render()}catch(e){msg(e.message,true)}finally{b.disabled=false}};","$('logout').onclick=async()=>{const b=$('logout');if(b.disabled)return;b.disabled=true;try{if(!offline){await api('logout',{});if(await api('me'))throw Error('Logout could not be verified. Please retry.')}user=null;records=[];page='dashboard';clearMsg();render();window.scrollTo(0,0)}catch(e){msg(e.message,true)}finally{b.disabled=false}};",1)
 text=text.replace("await api('password',Object.fromEntries(new FormData(e.target)));user=await api('me');await load();render();msg(tr('Password changed','पासवर्ड परिवर्तन भयो'))","await api('password',Object.fromEntries(new FormData(e.target)));user=null;records=[];page='dashboard';render();msg(tr('Password changed. Please sign in with your new password.','पासवर्ड परिवर्तन भयो। नयाँ पासवर्डबाट लगइन गर्नुहोस्।'))",1)
 text=text.replace("fetch('/api/'+path,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-DKFL':'1'},body:JSON.stringify(data)})","fetch('/api/'+path,data===undefined?{credentials:'same-origin',cache:'no-store'}:{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-DKFL':'1'},body:JSON.stringify(data)})",1)
 text=text.replace('id="password" hidden>🔑','id="password" hidden>Change password',1)
 text=text.replace('Farm Management • Version 17.1','Farm Management • Version 17.2',1)
 text=text.replace('</script></html>','</script><style>.dkfl-pw-row{display:flex;align-items:stretch;gap:6px;width:100%}.dkfl-pw-row input{flex:1;min-width:0}.dkfl-pw-toggle{flex:0 0 auto;min-width:68px;min-height:44px}header .actions{flex-wrap:wrap}#logout:not([hidden]){display:inline-block;min-height:44px;background:#9d3232;color:white}#password:not([hidden]){min-height:44px}[hidden]{display:none!important}</style><script>\n(function(){const app=document.getElementById(\'app\');function enhance(){app.querySelectorAll(\'input[type="password"]\').forEach(input=>{if(input.dataset.pwToggle)return;input.dataset.pwToggle=\'1\';const row=document.createElement(\'div\');row.className=\'dkfl-pw-row\';input.before(row);row.append(input);const b=document.createElement(\'button\');b.type=\'button\';b.className=\'alt dkfl-pw-toggle\';b.textContent=\'Show\';b.setAttribute(\'aria-label\',\'Show password\');b.setAttribute(\'aria-pressed\',\'false\');b.addEventListener(\'click\',()=>{const show=input.type===\'password\';input.type=show?\'text\':\'password\';b.textContent=show?\'Hide\':\'Show\';b.setAttribute(\'aria-label\',show?\'Hide password\':\'Show password\');b.setAttribute(\'aria-pressed\',String(show));});row.append(b);});}new MutationObserver(enhance).observe(app,{childList:true,subtree:true});enhance();})();</script></html>',1)
 text=text.replace("$('logout').onclick=async()=>{try{if(!offline)await api('logout');user=null;records=[];page='dashboard';render()}catch(e){msg(e.message,true)}};","$('logout').onclick=async()=>{const b=$('logout');if(b.disabled)return;b.disabled=true;try{if(!offline){await api('logout',{});if(await api('me'))throw Error('Logout could not be verified. Please retry.')}user=null;records=[];page='dashboard';clearMsg();render();window.scrollTo(0,0)}catch(e){msg(e.message,true)}finally{b.disabled=false}};",1)
 text=text.replace('Farm Management • Version 8','Farm Management • Version 17.2',1)
 return text.encode('utf-8')

class Handler(BaseHTTPRequestHandler):
 timeout=20
 def reply(self,status,obj,headers=()):
  raw=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff')
  for k,v in headers:self.send_header(k,v)
  self.end_headers(); self.wfile.write(raw)
 def cookie(self,token,age): return f'dkfl={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+('; Secure' if os.getenv('DKFL_SECURE_COOKIE')=='1' else '')
 def session(self,c):
  jar=SimpleCookie(); jar.load(self.headers.get('Cookie','')); token=jar.get('dkfl'); token=token.value if token else ''
  row=c.execute('SELECT u.name,u.role,u.must_change FROM sessions s JOIN users u ON u.name=s.name WHERE token=? AND expires>?',(token,int(time.time()))).fetchone(); return row,token
 def do_GET(self):
  path=urlparse(self.path).path
  if path=='/healthz':
   try:
    with db() as c:c.execute('SELECT 1 FROM users LIMIT 1').fetchone()
    return self.reply(200,{'status':'ok'})
   except sqlite3.Error:return self.reply(503,{'status':'unavailable'})
  if path in ('/manifest.webmanifest','/icon-192.png','/icon-512.png','/sw.js'):
   raw=(ROOT/path[1:]).read_bytes();self.send_response(200);self.send_header('Content-Type','application/manifest+json' if path.endswith('webmanifest') else ('text/javascript' if path.endswith('.js') else 'image/png'));self.send_header('Content-Length',str(len(raw)));self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(raw);return
  if path=='/':
   raw=patched_index(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.end_headers(); self.wfile.write(raw); return
  with db() as c:
   u,_=self.session(c)
   if path=='/api/me': return self.reply(200,dict(u) if u else None)
   if not u:return self.reply(401,{'error':'Login required'})
   if u['role']=='disabled':return self.reply(403,{'error':'Account disabled'})
   if u['must_change']:return self.reply(403,{'error':'Change initial password first'})
   if path=='/api/workflow':return self.reply(200,workflow.view(c,u))
   if path=='/api/performance':return self.reply(200,performance.view(c,u))
   if path=='/api/contacts' and u['role']=='owner':return self.reply(200,[dict(r) for r in c.execute('SELECT u.name,u.role,t.mobile,t.email FROM users u LEFT JOIN contacts t ON u.name=t.name ORDER BY u.name')])
   if path=='/api/alerts':
    rr=c.execute("SELECT a.*, EXISTS(SELECT 1 FROM alert_seen s WHERE s.alert_id=a.id AND s.name=?) AS seen FROM alerts a WHERE ?='owner' OR department=? ORDER BY id DESC LIMIT 200",(u['name'],u['role'],u['role']))
    return self.reply(200,[dict(r) for r in rr if performance.alert_visible(c,u,r)])
   if path=='/api/alert-settings' and u['role']=='owner':return self.reply(200,alerts.settings(c))
   if path=='/api/limits' and u['role'] in ('owner','sales','purchase'):return self.reply(200,alerts.list_limits(c,u['role']))
   if path=='/api/push-key':return self.reply(200,{'key':os.getenv('DKFL_VAPID_PUBLIC_KEY','')})
   if path=='/api/erp-dashboard':
    try:
     from datetime import datetime
     from zoneinfo import ZoneInfo
     day=datetime.now(ZoneInfo('Asia/Kathmandu')).date().isoformat();q=parse_qs(urlparse(self.path).query);return self.reply(200,erp_dashboard.dashboard(erp_dashboard_rows(c),integrated_build(c),u['role'],q.get('from',[day])[0],q.get('to',[day])[0]))
    except (ValueError,KeyError,TypeError) as e:return self.reply(400,{'error':str(e)})
   if path=='/api/integrated':
    try:
     q=parse_qs(urlparse(self.path).query); return self.reply(200,integrated_report(integrated_build(c),u['role'],q.get('asof',[None])[0],q.get('from',[None])[0]))
    except (ValueError,KeyError,TypeError) as e:return self.reply(400,{'error':str(e)})
   if path=='/api/records':
    result=[{'id':r['id'],'module':r['module'],'data':json.loads(r['data']),'author':r['author'],'updated':r['updated']} for r in c.execute('SELECT * FROM records ORDER BY updated DESC') if allowed(u['role'],r['module'],json.loads(r['data']))]
    if u['role'] in ('owner','sales'):
     try:result.extend({'id':rid,'module':m,'data':d,'author':'AUTO TRANSFER','updated':d['date']} for rid,m,d in integrated_build(c)['virtual'])
     except (ValueError,KeyError,TypeError) as e:return self.reply(400,{'error':str(e)})
    return self.reply(200,result)
   if path=='/api/users' and u['role']=='owner': return self.reply(200,[dict(r) for r in c.execute('SELECT name,role,must_change FROM users ORDER BY name')])
   if path=='/api/cancelled' and u['role']=='owner':return self.reply(200,[{**dict(r),'data':json.loads(r['data'])} for r in c.execute('SELECT * FROM cancelled ORDER BY cancelled_at DESC')])
   if path=='/api/audit' and u['role']=='owner':return self.reply(200,[dict(r) for r in c.execute('SELECT at,actor,action,module,record_id FROM audit ORDER BY id DESC LIMIT 1000')])
   return self.reply(404,{'error':'Not found'})
 def do_POST(self):
  if self.headers.get('X-DKFL')!='1':return self.reply(403,{'error':'Invalid request'})
  try:
   size=int(self.headers.get('Content-Length','0'))
   if not 0<size<=1500000:raise ValueError('Request too large')
   data=json.loads(self.rfile.read(size)); path=urlparse(self.path).path
   with db() as c:
    u,token=self.session(c)
    if path in ('/api/passkey-login-options','/api/passkey-login-verify'):
     name=str(data.get('name','')).lower()[:40]
     if not permit_login(name,self.client_address[0],int(time.time())):return self.reply(429,{'error':'Too many attempts'})
     try:
      if path.endswith('options'):return self.reply(200,passkeys.options(c,name,'login'))
      r=passkeys.verify(c,data,'login',name=name);newtoken=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions VALUES(?,?,?)',(newtoken,r['name'],int(time.time())+86400));c.commit();return self.reply(200,{'name':r['name'],'role':r['role'],'must_change':0},[('Set-Cookie',self.cookie(newtoken,86400))])
     except ImportError:return self.reply(503,{'error':'Passkey dependencies not installed'})
    if path in ('/api/recovery-request','/api/recovery-verify','/api/login-otp'):
     identity=str(data.get('identity',data.get('id','')))[:256]
     if not permit_login('otp:'+identity,self.client_address[0],int(time.time())):return self.reply(429,{'error':'Too many attempts; try later'})
     kind=data.get('kind','reset');channel=data.get('channel','sms')
     if path=='/api/recovery-request':
      if kind not in ('reset','username') or channel not in ('sms','email'):raise ValueError('Invalid recovery option')
      return self.reply(200,{'id':recovery.issue(c,recovery.lookup(c,identity),kind,channel),'message':'If the account and contact match, a code will be sent.'})
     if path=='/api/login-otp':
      r=recovery.verify(c,data,'login');newtoken=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions VALUES(?,?,?)',(newtoken,r['name'],int(time.time())+86400));c.commit();return self.reply(200,{'name':r['name'],'role':r['role'],'must_change':r['must_change']},[('Set-Cookie',self.cookie(newtoken,86400))])
     if kind not in ('reset','username'):raise ValueError('Invalid recovery option')
     if kind=='reset' and not 12<=len(str(data.get('password','')))<=256:raise ValueError('Password requires 12–256 characters')
     r=recovery.verify(c,data,kind)
     if kind=='username':return self.reply(200,{'username':r['name']})
     salt=secrets.token_hex(16);c.execute('UPDATE users SET salt=?,pw=?,must_change=0 WHERE name=?',(salt,hashpw(data['password'],salt),r['name']));c.execute('DELETE FROM sessions WHERE name=?',(r['name'],));c.execute('DELETE FROM passkeys WHERE name=?',(r['name'],));c.execute('DELETE FROM push_subscriptions WHERE name=?',(r['name'],));c.execute('UPDATE otp SET expires=0 WHERE name=?',(r['name'],));c.execute('INSERT INTO audit(actor,action,module,record_id,detail) VALUES(?,?,?,?,?)',(r['name'],'otp_reset','security',r['name'],''));c.commit();return self.reply(200,{'reset':True})
    if path=='/api/login':
     name=str(data.get('name','')).lower()[:40]; pw=str(data.get('password',''))[:256]; now=int(time.time())
     if not permit_login(name,self.client_address[0],now):return self.reply(429,{'error':'Too many login attempts; try later'})
     r=recovery.lookup(c,name)
     if not r or r['role']=='disabled' or not hmac.compare_digest(hashpw(pw,r['salt']),r['pw']):
      return self.reply(401,{'error':'Incorrect username or password'})
     name=r['name']
     if r['role']=='owner' and not r['must_change'] and (r['mobile'] or r['email']) and os.getenv('DKFL_OWNER_OTP')=='1':
      return self.reply(200,{'otp_required':True,'id':recovery.issue(c,r,'login','sms' if r['mobile'] else 'email')})
     token=secrets.token_urlsafe(32); c.execute('DELETE FROM sessions WHERE expires<?',(int(time.time()),)); c.execute('INSERT INTO sessions VALUES(?,?,?)',(token,name,int(time.time())+86400)); c.commit(); return self.reply(200,{'name':name,'role':r['role'],'must_change':r['must_change']},[('Set-Cookie',self.cookie(token,86400))])
    if path=='/api/logout':
     c.execute('DELETE FROM sessions WHERE token=?',(token,)); c.commit();return self.reply(200,{},[('Set-Cookie',self.cookie('',0))])
    if not u:return self.reply(401,{'error':'Login required'})
    if path=='/api/password':
     pw=str(data.get('password','')); old=str(data.get('old','')); r=c.execute('SELECT * FROM users WHERE name=?',(u['name'],)).fetchone()
     if not 12<=len(pw)<=256 or len(old)>256:raise ValueError('Password requires 12–256 characters')
     if not hmac.compare_digest(hashpw(old,r['salt']),r['pw']):raise ValueError('Incorrect current password')
     salt=secrets.token_hex(16); c.execute('UPDATE users SET salt=?,pw=?,must_change=0 WHERE name=?',(salt,hashpw(pw,salt),u['name']));c.execute('DELETE FROM sessions WHERE name=?',(u['name'],));c.commit();return self.reply(200,{},[('Set-Cookie',self.cookie('',0))])
    if u['role']=='disabled':return self.reply(403,{'error':'Account disabled'})
    if u['must_change']:return self.reply(403,{'error':'Change initial password first'})
    if path=='/api/logout-all':
     c.execute('DELETE FROM sessions WHERE name=?',(u['name'],));c.commit();return self.reply(200,{},[('Set-Cookie',self.cookie('',0))])
    if path=='/api/contact' and u['role']=='owner':recovery.contact(c,data,u['name']);c.commit();return self.reply(200,{})
    if path=='/api/logout-all':c.execute('DELETE FROM sessions WHERE name=?',(u['name'],));c.commit();return self.reply(200,{},[('Set-Cookie',self.cookie('',0))])
    if path.removeprefix('/api/') in ('target','target-cancel','progress','explain','warning','warning-ack','warning-revoke','warning-reply'):
     try:
      result=performance.apply(c,u,path.removeprefix('/api/'),data);c.commit();return self.reply(200,result)
     except PermissionError:return self.reply(403,{'error':'Department access denied'})
    if path.startswith('/api/workflow-'):
     try:
      result=workflow.apply(c,u,path.split('workflow-',1)[1],data);c.commit();return self.reply(200,result)
     except PermissionError:return self.reply(403,{'error':'Department access denied'})
    if path=='/api/alert-seen':
     aid=int(data['id']);r=c.execute('SELECT * FROM alerts WHERE id=?',(aid,)).fetchone()
     if not r or u['role'] not in ('owner',r['department']) or not performance.alert_visible(c,u,r):return self.reply(403,{'error':'Not permitted'})
     c.execute('INSERT OR IGNORE INTO alert_seen VALUES(?,?)',(aid,u['name']));return self.reply(200,{})
    if path=='/api/alert-settings' and u['role']=='owner':return self.reply(200,alerts.set_settings(c,data))
    if path=='/api/limit' and u['role']=='owner':alerts.set_limit(c,data);return self.reply(200,{})
    if path=='/api/push-subscribe':
     ep=str(data.get('endpoint',''));url=urlparse(ep);host=url.hostname or ''
     if url.scheme!='https' or url.port not in (None,443) or url.username or url.password or host not in ('fcm.googleapis.com','updates.push.services.mozilla.com','web.push.apple.com','push.services.mozilla.com') and not host.endswith('.notify.windows.com'):raise ValueError('Unsupported push endpoint')
     if not all(data.get('keys',{}).get(k) for k in ('p256dh','auth')) or len(ep)>2000:raise ValueError('Invalid push subscription')
     c.execute('INSERT OR REPLACE INTO push_subscriptions VALUES(?,?,?)',(ep,u['name'],json.dumps(data)));return self.reply(200,{})
    if path=='/api/passkey-register-options':
     try:return self.reply(200,passkeys.options(c,u['name'],'register',token))
     except ImportError:return self.reply(503,{'error':'Passkey dependencies not installed'})
    if path=='/api/passkey-register-verify':passkeys.verify(c,data,'register',u['name'],token);return self.reply(200,{})
    if path=='/api/passkey-remove':c.execute('DELETE FROM passkeys WHERE name=?',(u['name'],));return self.reply(200,{})
    if path=='/api/staff' and u['role']=='owner':
     name=str(data.get('name','')).strip().lower(); role=str(data.get('role','')); action=data.get('action'); existing=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
     if not re.fullmatch(r'[a-z0-9_.-]{2,40}',name) or name=='owner' or (existing and existing['role']=='owner'):raise ValueError('Invalid staff username')
     if action=='create' and not existing and role in ROLES[1:]:
      pw=secrets.token_urlsafe(12); salt=secrets.token_hex(16); c.execute('INSERT INTO users VALUES(?,?,?,?,1)',(name,role,salt,hashpw(pw,salt)))
     elif action=='reset' and existing:
      pw=secrets.token_urlsafe(12); salt=secrets.token_hex(16); c.execute('UPDATE users SET salt=?,pw=?,must_change=1 WHERE name=?',(salt,hashpw(pw,salt),name))
     elif action=='role' and existing and role in ROLES[1:]:
      pw=None; c.execute('UPDATE users SET role=? WHERE name=?',(role,name))
     elif action=='disable' and existing:
      pw=None; c.execute("UPDATE users SET role='disabled' WHERE name=?",(name,))
     else:raise ValueError('Invalid staff action')
     c.execute('UPDATE otp SET expires=0 WHERE name=?',(name,));c.execute('DELETE FROM sessions WHERE name=?',(name,));c.execute('DELETE FROM passkeys WHERE name=?',(name,));c.execute('DELETE FROM push_subscriptions WHERE name=?',(name,));c.execute('INSERT INTO audit(actor,action,module,record_id,detail) VALUES(?,?,?,?,?)',(u['name'],action,'staff',name,role));c.commit();return self.reply(200,{'temporary_password':pw})
    c.execute('BEGIN IMMEDIATE')
    before_limits=alerts.balances(c)
    module=data.get('module'); rid=str(data.get('id') or secrets.token_hex(16))
    if rid.startswith('auto_') or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',rid):raise ValueError('Invalid record ID')
    if (module=='employees' and u['role'] not in ('owner','hr')) or not allowed(u['role'],module):return self.reply(403,{'error':'Department access denied'})
    old=c.execute('SELECT * FROM records WHERE id=?',(rid,)).fetchone()
    if old and (old['module']!=module or not allowed(u['role'],module,json.loads(old['data']))):return self.reply(403,{'error':'Record module mismatch'})
    if old and u['role']!='owner':return self.reply(403,{'error':'Only Admin may edit or cancel records'})
    if c.execute('SELECT 1 FROM cancelled WHERE id=?',(rid,)).fetchone():return self.reply(409,{'error':'Cancelled record cannot be reused'})
    if path=='/api/save':
     clean_data=clean(module,data.get('data'))
     if module in erp_dashboard.PRODUCTION:
      previous=json.loads(old['data']) if old else {}
      if not allowed(u['role'],module,clean_data):return self.reply(403,{'error':'Department access denied'})
      if not old or previous.get('_automatic_v17'):
       clean_data=erp_dashboard.auto_prepare(c,module,clean_data,u['name'])
     if module.startswith('flow_') and clean_data.get('kind')=='Opening'  and u['role']!='owner':raise ValueError('Only Admin can post opening stock')
     if module.startswith(('flow_','acct_','buy_','sale_')) or module in erp_dashboard.PRODUCTION:

      clean_data['_seq']=json.loads(old['data']).get('_seq',0) if old else 1+max([json.loads(r['data']).get('_seq',0) for r in c.execute('SELECT data FROM records')]+[0])
     if module in ('sales','stock') and not old:raise ValueError('Legacy module: use new sales forms')
     if module.startswith('buy_'):
      if module in ('buy_items','buy_suppliers') and old:
       prev=json.loads(old['data'])
       if prev.get('code')!=clean_data.get('code') or (module=='buy_items' and prev.get('unit')!=clean_data.get('unit')):raise ValueError('Master code and unit immutable')
     if module.startswith('sale_'):
      if module in ('sale_items','sale_customers') and old:
       prev=json.loads(old['data'])
       if prev.get('code')!=clean_data.get('code') or (module=='sale_items' and prev.get('unit')!=clean_data.get('unit')):raise ValueError('Master code and unit are immutable; create new master instead')
     if not allowed(u['role'],module,clean_data): return self.reply(403,{'error':'Department access denied'})
     if module=='hr_payroll' and clean_data.get('post_payroll')=='Yes':
      emp=next((d for row in c.execute("SELECT data FROM records WHERE module='employees'") if (d:=json.loads(row['data'])).get('employee')==clean_data['employee']),None)
      if not emp:raise ValueError('Register employee before payroll')
      clean_data['pay_department']=json.loads(old['data']).get('pay_department',emp['department']) if old else emp['department']
     if module=='employees':
      for row in c.execute("SELECT id,data FROM records WHERE module='employees'"):
       if row['id']!=rid and json.loads(row['data']).get('employee')==clean_data['employee']:raise ValueError('Employee ID already registered')
     if module.startswith('attendance_'):
      dep=module[len('attendance_'):]; emp=next((d for row in c.execute("SELECT data FROM records WHERE module='employees'") if (d:=json.loads(row['data'])).get('employee')==clean_data['employee'] and d.get('department')==dep and d.get('status')=='Active'),None)
      if not emp:raise ValueError('Select an active employee registered in this department')
      clean_data['name']=emp['name']
      for row in c.execute("SELECT id,data FROM records WHERE module LIKE 'attendance_%'"):
       d=json.loads(row['data'])
       if row['id']!=rid and d.get('employee')==clean_data['employee'] and d.get('date')==clean_data['date']:raise ValueError('Attendance already recorded for this employee and date; edit existing record')
     author=old['author'] if old else u['name']; c.execute('INSERT OR REPLACE INTO records VALUES(?,?,?,?,CURRENT_TIMESTAMP)',(rid,module,json.dumps(clean_data,ensure_ascii=False),author)); action='edit' if old else 'create'
    elif path=='/api/delete' and u['role']=='owner' and old:
     reason=str(data.get('reason','')).strip()
     if not reason or len(reason)>1000:raise ValueError('Cancellation reason required (max 1000 characters)')
     c.execute('INSERT INTO cancelled(id,module,data,author,updated,cancelled_by,reason) VALUES(?,?,?,?,?,?,?)',(rid,module,old['data'],old['author'],old['updated'],u['name'],reason))
     c.execute('DELETE FROM records WHERE id=?',(rid,));action='cancel'
    else:return self.reply(403,{'error':'Not permitted'})
    if module.startswith(('sale_','buy_','flow_','acct_')) or module in erp_dashboard.PRODUCTION or module in ('hr_payroll','employees'):
     validate_purchase(c)
     integrated_build(c)
     alerts.check_limits(c,before_limits)
    c.execute('INSERT INTO audit(actor,action,module,record_id,detail) VALUES(?,?,?,?,?)',(u['name'],action,module,rid,old['data'] if old else ''));c.commit();return self.reply(200,{'id':rid})
  except (ValueError,TypeError,KeyError,OverflowError) as e:return self.reply(400,{'error':str(e)})
  except Exception as e: print(type(e).__name__,flush=True);return self.reply(500,{'error':'Server error'})
if __name__=='__main__':
 init(); threading.Thread(target=alerts.worker,args=(db,),daemon=True).start(); port=int(os.getenv('PORT','8000')); print(f'DKFL server at http://127.0.0.1:{port}',flush=True);ThreadingHTTPServer((os.getenv('HOST','127.0.0.1'),port),Handler).serve_forever()
