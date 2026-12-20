"""Zero-dependency, local-only documentation analysis and deterministic code compiler."""
import ast, hashlib, json, math, os, re, time, types, logging
from collections import Counter
from urllib.parse import urlparse

MAX_DOC=60000
MAX_FILES=12
MAX_FILE=18000
OLLAMA_URL=None
MODEL='qwen2.5-coder:1.5b'
CAL_URL='https://developer.calendly.com/api-docs/4b402d5ab3edd-calendly-developer'
CAL_DOC='''{
 "openapi":"3.0.3", "info":{"title":"Calendly (curated contract excerpt)","version":"1"},
 "servers":[{"url":"https://api.calendly.com"}],
 "components":{"securitySchemes":{"token":{"type":"http","scheme":"bearer"}}}, "security":[{"token":[]}],
 "paths":{
 "/users/me":{"get":{"summary":"Get current authenticated user and organization"}},
 "/organization_memberships":{"get":{"summary":"List organization user memberships","parameters":[{"name":"organization","in":"query","required":true},{"name":"page_token","in":"query"}],"x-items":"collection","x-next":"pagination.next_page_token","x-page-param":"page_token","x-user-id":"user.uri","x-email":"user.email"}},
 "/scheduled_events":{"get":{"summary":"List scheduled events by host, usage proxy","parameters":[{"name":"organization","in":"query","required":true},{"name":"min_start_time","in":"query"},{"name":"max_start_time","in":"query"},{"name":"page_token","in":"query"}],"x-items":"collection","x-next":"pagination.next_page_token","x-page-param":"page_token","x-usage-user":"event_memberships[].user"}}
 }}'''
TEST_DOC='''{
 "openapi":"3.0.3","info":{"title":"Test Workspaces API (fictional)","version":"1"},"servers":[{"url":"https://test-workspaces.invalid/v1"}],
 "components":{"securitySchemes":{"apiKey":{"type":"apiKey","in":"header","name":"X-API-Key"}}},"security":[{"apiKey":[]}],
 "paths":{"/directory/people":{"get":{"summary":"List employee directory users","x-items":"items","x-next":"next_cursor","x-page-param":"cursor","x-user-id":"employee_id","x-email":"email"}},
 "/audit/activity":{"get":{"summary":"List user activity events for usage reporting","x-items":"items","x-next":"next_cursor","x-page-param":"cursor","x-usage-user":"actor_id"}},
 "/admin/delete":{"delete":{"summary":"Delete users"}}}
 }'''
# Small, transparent endpoint text classifier; no paid service or downloaded weights.
TRAIN={
 'users':['list users members organization membership memberships organization memberships','list employees people directory accounts','fetch team users identities profiles','enumerate staff members employee records'],
 'usage':['list activity usage events audit activity','list scheduled events meetings host','retrieve activity metrics user actions','audit logs engagement events usage reporting'],
 'other':['get current authenticated user identity me','list groups settings roles permissions','get user by id single resource','list billing invoices plans organizations']}
VOCAB=set();COUNTS={}
def words(s): return re.findall(r'[a-z]+',s.lower().replace('_',' '))
for k,examples in TRAIN.items():
 COUNTS[k]=Counter(w for t in examples for w in words(t));VOCAB.update(COUNTS[k])
def scores(s):
 w=words(s);out={k:sum(math.log((c[x]+1)/(sum(c.values())+len(VOCAB))) for x in w if x in VOCAB) for k,c in COUNTS.items()}
 peak=max(out.values());p={k:math.exp(v-peak) for k,v in out.items()};z=sum(p.values());return {k:v/z for k,v in p.items()}
def clean_path(path):
 if not isinstance(path,str) or not re.fullmatch(r'/[A-Za-z0-9_./-]{1,180}',path) or path.startswith('//') or '..' in path: raise ValueError('Only static read-only GET paths are supported; resolve path parameters first.')
 return path
def dotted(value, default=''):
 v=value or default
 if not isinstance(v,str) or not re.fullmatch(r'[A-Za-z0-9_]+(?:\[\])?(?:\.[A-Za-z0-9_]+(?:\[\])?)*',v): raise ValueError('Invalid mapping path; use dot notation or [] for a nested list.')
 return v
def model_plan(ops, scope):
 raise ValueError('LLM inference disabled in hosted demo.')

def analyze(doc,app,scope,auth='Bearer token',use_ai=False):
 if not isinstance(doc,str) or len(doc)>MAX_DOC: raise ValueError('Documentation must be text under 60,000 characters.')
 doc=doc.strip();source='Uploaded or pasted OpenAPI JSON';raw=doc
 if doc.startswith('https://developer.calendly.com/') and (doc.split('/')[2]=='developer.calendly.com'):
  raw=CAL_DOC;source='Bundled curated Calendly documentation excerpt (offline; not a live fetch)'
 elif doc in ('Test HRIS API guide (fictional)','Test Workspaces API guide (fictional)'):
  raw=TEST_DOC;source='Bundled fictional OpenAPI fixture'
 elif doc.startswith(('http://','https://')): raise ValueError('External fetching is disabled to guarantee zero cost and prevent SSRF. Paste/upload the API OpenAPI JSON instead.')
 try: spec=json.loads(raw)
 except json.JSONDecodeError: raise ValueError('Use OpenAPI JSON or the bundled Calendly URL. Arbitrary HTML/PDF needs conversion to structured JSON first.')
 if not isinstance(spec,dict) or not str(spec.get('openapi','')).startswith('3.'): raise ValueError('OpenAPI 3.x JSON is required.')
 servers=spec.get('servers') or [];base=(servers[0].get('url') if servers and isinstance(servers[0],dict) else '') or ''
 parsed=urlparse(base)
 if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or '{' in base: raise ValueError('A fixed HTTPS API server is required.')
 schemes=spec.get('components',{}).get('securitySchemes',{});used=spec.get('security') or []
 names=[k for item in used if isinstance(item,dict) for k in item]
 selected=next((schemes[k] for k in names if k in schemes),None)
 if not selected: raise ValueError('Document the API authentication scheme in components.securitySchemes and security.')
 kind=selected.get('type');header='Authorization'
 if kind=='http' and selected.get('scheme','').lower()=='bearer': method='Bearer token'
 elif kind=='apiKey' and selected.get('in')=='header' and re.fullmatch(r'[A-Za-z0-9-]{1,80}',selected.get('name','')): method='API key';header=selected['name']
 else: raise ValueError('Unsupported authentication for this PoC. Bearer tokens and header API keys only; OAuth token exchange is deferred.')
 ops=[];skipped=0
 for path,item in spec.get('paths',{}).items():
  if not isinstance(item,dict) or not isinstance(item.get('get'),dict): continue
  try:clean_path(path)
  except ValueError: skipped+=1;continue
  op=item['get'];
  if 'security' in op and op['security'] != used: skipped+=1;continue
  label=' '.join([path,str(op.get('summary','')),str(op.get('operationId','')),str(op.get('description',''))[:350]])
  ops.append({'path':path,'summary':str(op.get('summary',''))[:240],'op':op,'scores':scores(label)})
 if len(ops)<2 or len(ops)>80: raise ValueError('Provide 2–80 documented static GET endpoints.')
 engine='Offline ML endpoint classifier + deterministic compiler';tokens=None
 if use_ai:
  choices,tokens=model_plan([{'index':i,'path':o['path'],'summary':o['summary']} for i,o in enumerate(ops)],scope)
  u,e=choices.get('users'),choices.get('usage')
  if type(u) is not int or type(e) is not int or not 0<=u<len(ops) or not 0<=e<len(ops) or u==e: raise ValueError('Local LLM did not identify two valid distinct documented endpoints. Review the source or switch to offline classifier.')
  engine='Local Ollama '+MODEL+' + deterministic compiler'
 else:
  u=max(range(len(ops)),key=lambda i:ops[i]['scores']['users']);e=max(range(len(ops)),key=lambda i:ops[i]['scores']['usage'])
  if u==e or ops[u]['scores']['users']<.5 or ops[e]['scores']['usage']<.5: raise ValueError('Could not confidently distinguish user and usage endpoints. Clarify operation summaries or use local AI.')
 def config(o,role):
  op=o['op'];params=[x for x in op.get('parameters',[]) if isinstance(x,dict) and x.get('in')=='query'];required=[x.get('name') for x in params if x.get('required')]
  # Explicit mapping extensions are intentionally required; do not invent schemas.
  missing=[k for k in ('x-items','x-next','x-page-param', 'x-user-id' if role=='users' else 'x-usage-user') if k not in op]
  if missing: raise ValueError(f"{o['path']}: missing explicit mapping hints {', '.join(missing)}. Add documented response mappings; no guessed contract.")
  cfg={'path':clean_path(o['path']),'items':dotted(op['x-items']),'next':dotted(op['x-next']),'page_param':dotted(op['x-page-param']),'required':required,'parameters':[x.get('name') for x in params]}
  if role=='users':cfg.update(id=dotted(op['x-user-id']),email=dotted(op.get('x-email'),'email'))
  else:cfg['actor']=dotted(op['x-usage-user'])
  return cfg
 plan={'app':app[:100],'source':source,'source_sha256':hashlib.sha256(raw.encode()).hexdigest(),'engine':engine,'tokens':tokens,'base_url':base.rstrip('/'),'auth':method,'header':header,'users':config(ops[u],'users'),'usage':config(ops[e],'usage'),'warnings':['Usage events are a proxy, not actual login/attendance unless documentation establishes that meaning.','Verify access scopes, required filters and mappings before release.','Mock fixtures are synthetic; no real vendor API call or live credential is used.'],'confidence':{'users':round(ops[u]['scores']['users'],3),'usage':round(ops[e]['scores']['usage'],3)}}
 if skipped:plan['warnings'].append(f'{skipped} unsupported parameterized GET paths skipped.')
 return plan

def validate_plan(p):
 if not isinstance(p,dict): raise ValueError('Plan required')
 b=urlparse(p.get('base_url',''));assert b.scheme=='https' and b.hostname and not b.username and not b.password and not b.query and not b.fragment,'Invalid base URL'
 assert p.get('auth') in ('Bearer token','API key'),'Unsupported auth'
 assert re.fullmatch(r'[A-Za-z0-9-]{1,80}',p.get('header','')),'Invalid auth header'
 for role in ('users','usage'):
  v=p[role];clean_path(v['path']);assert isinstance(v.get('required'),list) and all(isinstance(s,str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,80}',s) for s in v['required']),'Invalid parameters'
  for k in ('items','next','page_param')+ (('id','email') if role=='users' else ('actor',)):dotted(v[k])
 assert p['users']['path']!=p['usage']['path'],'Separate endpoints required'
 return p

def generate(p):
 p=validate_plan(p); u=p['users'];e=p['usage']
 return {
 'client.py':'''from auth import auth_headers
from errors import request_with_retry
from logging_config import log_result
from time import monotonic
BASE_URL = %r

def get(transport, path, params, token):
    if not path.startswith('/') or path.startswith('//') or '..' in path:
        raise ValueError('Unsafe API path')
    started = monotonic()
    response = request_with_retry(transport, BASE_URL + path, params, auth_headers(token))
    log_result(response['status'], (monotonic()-started)*1000)
    return response['json']
'''%p['base_url'],
 'auth.py':'''# A runtime token is injected from a secret store; never generated or logged.
def auth_headers(token):
    if not token:
        raise ValueError('Missing test credential')
    return {%r: %s, 'Accept': 'application/json'}
'''%(p['header'],"'Bearer ' + token" if p['auth']=='Bearer token' else 'token'),
 'errors.py':'''import time

def request_with_retry(transport, url, params, headers, sleep=time.sleep):
    for attempt in range(3):
        try:
            r = transport('GET', url, params=params, headers=headers, timeout=5)
        except (TimeoutError, ConnectionError):
            if attempt == 2:
                raise RuntimeError('Timeout retry budget exhausted')
            sleep(min(2 ** attempt, 4)); continue
        status = r['status']
        if 200 <= status < 300:
            return r
        if status in (429, 500, 502, 503, 504):
            if attempt == 2:
                raise RuntimeError('HTTP retry budget exhausted')
            retry = str(r.get('headers', {}).get('Retry-After', ''))
            sleep(min(int(retry), 4) if retry.isdigit() else min(2**attempt, 4)); continue
        raise RuntimeError('HTTP error: ' + str(status))
    raise RuntimeError('Request failed')
''',
 'pagination.py':'''from client import get

def value(obj, path):
    for part in path.split('.'):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj

def paginate(transport, token, config, params=None, max_pages=20):
    params = dict(params or {})
    if any(not params.get(k) for k in config['required']):
        raise ValueError('Missing required query parameter')
    seen = set()
    for _ in range(max_pages):
        body = get(transport, config['path'], params, token)
        items = value(body, config['items'])
        if not isinstance(items, list):
            raise ValueError('Response collection missing or invalid')
        yield from items
        cursor = value(body, config['next'])
        if not cursor:
            return
        if not isinstance(cursor, str) or cursor in seen:
            raise ValueError('Invalid or repeated page token')
        seen.add(cursor)
        params[config['page_param']] = cursor
    raise RuntimeError('Page limit exceeded')
''',
 'users.py':'''from pagination import paginate, value
CONFIG = %r

def list_users(transport, token, params=None):
    result = []
    for item in paginate(transport, token, CONFIG, params):
        uid = value(item, CONFIG['id'])
        if not uid:
            raise ValueError('User ID missing')
        result.append({'id': uid, 'email': value(item, CONFIG['email'])})
    return result
'''%u,
 'usage.py':'''from collections import Counter
from pagination import paginate, value
CONFIG = %r

def get_usage(transport, token, params=None):
    counts = Counter()
    for event in paginate(transport, token, CONFIG, params):
        actor = CONFIG['actor']
        if '[].' in actor:
            parent, field = actor.split('[].', 1)
            group = value(event, parent)
            if not isinstance(group, list):
                raise ValueError('Usage actor collection missing')
            for member in set(value(x, field) for x in group):
                if member: counts[member] += 1
        else:
            uid = value(event, actor)
            if not uid: raise ValueError('Usage actor missing')
            counts[uid] += 1
    return dict(counts)
'''%e,
 'logging_config.py':'''import logging
logger = logging.getLogger('integration')

def log_result(status, duration_ms):
    logger.info('api_request', extra={'status': status, 'duration_ms': round(duration_ms, 2)})
# No tokens, request headers, raw payloads, or personal data in logs.
''',
 'test_integration.py':'''# Run after exporting this package: python3 test_integration.py
import json
from pathlib import Path
import mock_harness

if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    plan = json.loads((root / 'plan.json').read_text())
    files = {name: (root / name).read_text() for name in mock_harness.generate(plan)}
    report = mock_harness.validation(plan, files)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report['pass'] else 1)
''' }

def digest(files): return hashlib.sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def validation(p,files,scenario='normal'):
 expected=generate(p)
 if not isinstance(files,dict) or set(files)!=set(expected) or any(not isinstance(v,str) or len(v)>MAX_FILE for v in files.values()): raise ValueError('Package incomplete or too large.')
 report=[]
 def check(name,func):
  try: detail=func();report.append({'name':name,'pass':True,'detail':str(detail)})
  except Exception as ex: report.append({'name':name,'pass':False,'detail':str(ex)[:300]})
 check('Python syntax',lambda: ([ast.parse(code) for code in files.values()] and 'All eight files parsed by Python AST'))
 # Strict trust boundary: never execute arbitrary edited model/user code. Only compiler output,
 # optionally with comments/formatting changed (AST equivalence), is allowed into the mock harness.
 def equivalence():
  for name,code in files.items():
   if ast.dump(ast.parse(code),include_attributes=False)!=ast.dump(ast.parse(expected[name]),include_attributes=False):raise ValueError(name+': edited executable logic differs from trusted compiler output; manual review required. Regenerate to run the safe harness.')
  return 'Executable AST matches trusted compiler; comments/formatting may differ'
 check('Safe execution boundary',equivalence)
 if not all(x['pass'] for x in report): return {'pass':False,'checks':report,'digest':digest(files),'mode':'Static checks only; untrusted code not executed'}
 # Execute the trusted compiler output, not submitted text, against injected mock transport.
 modules={};import builtins
 real_import=builtins.__import__
 def importer(name,*args,**kwargs):
  if name in modules:return modules[name]
  if name in ('time','logging','collections'):return real_import(name,*args,**kwargs)
  raise ImportError('Disallowed module: '+name)
 for name in ('auth','errors','logging_config','client','pagination','users','usage'):
  m=types.ModuleType(name);modules[name]=m;m.__dict__['__builtins__']={**vars(builtins),'__import__':importer};exec(compile(expected[name+'.py'],name+'.py','exec'),m.__dict__)
 token='TEST_ONLY_TOKEN_NOT_A_REAL_SECRET';calls=[];logs=[]
 def put(obj,path,val):
  parts=path.split('.');cur=obj
  for part in parts[:-1]:cur=cur.setdefault(part,{})
  cur[parts[-1]]=val
 def fixture(cfg,role,page):
  item={}
  if role=='users':put(item,cfg['id'],'test-user-'+str(page));put(item,cfg['email'],'test'+str(page)+'@example.invalid')
  elif '[].' in cfg['actor']:
   a,b=cfg['actor'].split('[].',1);nested={};put(nested,b,'test-user-'+str(page));put(item,a,[nested])
  else:put(item,cfg['actor'],'test-user-'+str(page))
  out={};put(out,cfg['items'],[item]);put(out,cfg['next'],'page2' if page==1 else None);return out
 def transport(method,url,params,headers,timeout):
  assert method=='GET' and url.startswith(p['base_url']+'/') and timeout<=5,'Read-only or approved host violation'
  assert headers[p['header']]==('Bearer '+token if p['auth']=='Bearer token' else token),'Auth not applied'
  role=next((k for k in ('users','usage') if url==p['base_url']+p[k]['path']),None);assert role,'Unknown endpoint'
  cfg=p[role];calls.append((role,dict(params)));page=2 if params.get(cfg['page_param']) else 1
  if scenario=='permission_failure' and role=='users':return {'status':403,'json':{}}
  return {'status':200,'json':fixture(cfg,role,page)}
 def params(role):return {k:'test-value' for k in p[role]['required']}
 check('Authentication',lambda: ('Correct auth header' if modules['auth'].auth_headers(token)[p['header']]==('Bearer '+token if p['auth']=='Bearer token' else token) else (_ for _ in ()).throw(ValueError('Bad header'))))
 users=[];usage={}
 def user_test():
  users.extend(modules['users'].list_users(transport,token,params('users')));assert [x['id'] for x in users]==['test-user-1','test-user-2'],'User mapping mismatch';return '2 users normalized across 2 mock pages'
 def usage_test():
  usage.update(modules['usage'].get_usage(transport,token,params('usage')));assert usage=={'test-user-1':1,'test-user-2':1},'Usage mapping mismatch';return '2 activity events counted by user across 2 mock pages'
 class Capture(logging.Handler):
  def emit(self,record):logs.append(record.__dict__.copy())
 logger=modules['logging_config'].logger;handler=Capture();logger.addHandler(handler);oldlevel=logger.level;logger.setLevel(logging.INFO)
 try:
  check('User retrieval',user_test);check('Usage retrieval',usage_test)
  def pages():
   for role in ('users','usage'):assert sum(k==role for k,_ in calls)==2,role+' did not traverse 2 pages'
   return 'Both endpoints traversed two pages; page tokens observed'
  check('Pagination',pages)
  def retries():
   attempts=[];delays=[]
   def t(*a,**kw):attempts.append(1);return {'status':429,'headers':{'Retry-After':'1'}} if len(attempts)<3 else {'status':200}
   r=modules['errors'].request_with_retry(t,p['base_url']+'/test',{}, {},sleep=delays.append);assert len(attempts)==3 and delays==[1,1] and r['status']==200
   for status in (403,500):
    try:modules['errors'].request_with_retry(lambda *a,**k:{'status':status},p['base_url']+'/test',{}, {},sleep=lambda _:None)
    except RuntimeError:pass
    else:raise ValueError('Expected failure for '+str(status))
   return '429 recovered in 3 attempts; 403 and exhausted 500 blocked'
  check('Error handling',retries)
  def limit():
   cfg=p['users'];body=fixture(cfg,'users',1)
   try:list(modules['pagination'].paginate(lambda *a,**k:{'status':200,'json':body},token,cfg,params('users'),max_pages=2))
   except (RuntimeError,ValueError):return 'Repeated token/page cap blocked'
   raise ValueError('Pagination did not stop')
  check('Resource limits',limit)
  def log_check():
   assert logs and token not in str(logs) and 'example.invalid' not in str(logs),'Potential sensitive logging';return f'{len(logs)} request metadata events; no test token or email'
  check('Logging redaction',log_check)
  check('Read-only / network isolation',lambda:'All generated API calls used injected mock GET transport; no outbound network access')
 finally:logger.removeHandler(handler);logger.setLevel(oldlevel)
 return {'pass':all(x['pass'] for x in report),'checks':report,'digest':digest(files),'mode':'Executed trusted generated Python modules against synthetic in-memory API fixtures','users':users,'usage':usage}

# === VERCEL ADAPTER (not included in exported harness) ===
import base64, hmac, io, zipfile, secrets
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

# Serverless requests may reach different processes. Sign evidence bound to the exact
# plan and source digest; no server-side database, credentials or outbound API calls.
def _sign(data):
    key=os.environ.get('POC_EVIDENCE_KEY','')
    if len(key)<32: raise ValueError('Release evidence service is not configured.')
    payload=base64.urlsafe_b64encode(json.dumps(data,separators=(',',':'),sort_keys=True).encode()).decode().rstrip('=')
    return payload+'.'+hmac.new(key.encode(),payload.encode(),hashlib.sha256).hexdigest()
def _verify(ticket, record, approval=False):
    if not isinstance(ticket,str) or len(ticket)>2000 or '.' not in ticket: raise ValueError('Validation evidence is missing or stale. Rerun sandbox tests.')
    payload,sig=ticket.rsplit('.',1)
    key=os.environ.get('POC_EVIDENCE_KEY','')
    if len(key)<32 or not hmac.compare_digest(sig,hmac.new(key.encode(),payload.encode(),hashlib.sha256).hexdigest()): raise ValueError('Invalid validation evidence. Rerun sandbox tests.')
    e=json.loads(base64.urlsafe_b64decode(payload+'='*((-len(payload))%4)))
    if (e['id']!=str(record['id']) or e['digest']!=digest(record['files']) or e['plan']!=digest(record['plan']) or e['exp']<time.time() or approval and not e.get('approved')): raise ValueError('Validation evidence is stale or approval missing. Rerun tests.')
    return e

def _plan(p):
    # Reject large nested/unknown fields before generating code from a supplied plan.
    if not isinstance(p,dict) or len(json.dumps(p))>16000: raise ValueError('Invalid or oversized integration plan.')
    if len(p.get('base_url',''))>300: raise ValueError('Invalid base URL.')
    for role in ('users','usage'):
        c=p.get(role,{})
        allowed={'path','items','next','page_param','required','parameters','id','email'} if role=='users' else {'path','items','next','page_param','required','parameters','actor'}
        if not isinstance(c,dict) or set(c)-allowed: raise ValueError('Unsupported mapping fields.')
        for name,v in c.items():
            if name in ('required','parameters'):
                if not isinstance(v,list) or len(v)>20 or any(not isinstance(x,str) or len(x)>80 for x in v): raise ValueError('Invalid query parameters.')
            elif not isinstance(v,str) or len(v)>200: raise ValueError('Invalid mapping value.')
    return validate_plan(p)

def _export(x):
    p=_plan(x['plan']);files=x['files'];expected=generate(p)
    if not isinstance(files,dict) or set(files)!=set(expected) or any(not isinstance(v,str) or len(v)>MAX_FILE for v in files.values()): raise ValueError('Invalid generated package.')
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
        for name,code in files.items(): z.writestr(name,code)
        z.writestr('plan.json',json.dumps(p,indent=2))
        z.writestr('README.txt','Generated connector draft. Never execute unreviewed edits. Mock tests use synthetic data. No actual vendor integration or credential was used.')
        with open(__file__,encoding='utf-8') as f: source=f.read().split('# === VERCEL ADAPTER (not included in exported harness) ===',1)[0]
        z.writestr('mock_harness.py',source)
    return {'zip':base64.b64encode(b.getvalue()).decode()}

class handler(BaseHTTPRequestHandler):
    def reply(self,obj,status=200):
        raw=json.dumps(obj).encode();self.send_response(status);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(raw)
    def action(self): return parse_qs(urlsplit(self.path).query).get('action',[''])[0]
    def do_GET(self):
        if self.action()!='config': return self.reply({'error':'Not found'},404)
        self.reply({'session':'hosted-offline','model':'Offline ML classifier','remaining_local_ai_calls':0,'calendly':CAL_DOC,'test':TEST_DOC,'calendly_url':CAL_URL})
    def do_POST(self):
        # Same-origin clients only; no auth or secret input required for the demo.
        origin=self.headers.get('Origin',''); host=self.headers.get('Host','')
        if origin and urlsplit(origin).netloc!=host: return self.reply({'error':'Same-origin request required.'},403)
        if self.headers.get('X-Local-Session')!='hosted-offline': return self.reply({'error':'Demo session required.'},403)
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=250000: raise ValueError('Request exceeds size limit.')
            x=json.loads(self.rfile.read(n)); a=self.action()
            if not isinstance(x,dict): raise ValueError('Invalid request.')
            if a=='analyze':
                if x.get('mode','offline')!='offline': raise ValueError('Cloud/local LLM calls are disabled in the hosted zero-cost demo.')
                p=analyze(x['doc'],str(x['app'])[:100],str(x['scope'])[:1000],x.get('auth'),False);_plan(p)
                return self.reply({'plan':p,'remaining_local_ai_calls':0})
            if a=='generate': return self.reply({'files':generate(_plan(x['plan']))})
            if a=='validate':
                p=_plan(x['plan']);scenario=x.get('scenario','normal')
                if scenario not in ('normal','permission_failure'): raise ValueError('Unknown test scenario.')
                report=validation(p,x['files'],scenario)
                if report['pass']: report['ticket']=_sign({'id':str(x['id'])[:100],'digest':report['digest'],'plan':digest(p),'approved':False,'exp':int(time.time())+86400})
                return self.reply({'report':report})
            if a=='approve':
                _plan(x['plan']);e=_verify(x.get('ticket'),x);e['approved']=True
                return self.reply({'approved':True,'ticket':_sign(e)})
            if a=='release':
                _plan(x['plan']);_verify(x.get('ticket'),x,True)
                return self.reply({'released':True,'message':'Demo release record only; no connector deployment or vendor API call.'})
            if a=='export':return self.reply(_export(x))
            return self.reply({'error':'Unknown action'},404)
        except (ValueError,KeyError,TypeError,AssertionError,AttributeError,IndexError,RecursionError) as e: return self.reply({'error':str(e)[:400] or 'Invalid request.'},400)
        except Exception: return self.reply({'error':'Could not complete this request. Review the API plan or retry.'},500)
    def log_message(self,*args): pass
