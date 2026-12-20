#!/usr/bin/env python3
"""Local-only PoC; Python 3.10+ standard library. No external services or paid APIs."""
import json, pathlib, threading, webbrowser, sys, os, time, hashlib, secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
import engine
ROOT=pathlib.Path(__file__).resolve().parent
PORT=8765
SESSION=secrets.token_urlsafe(24)
AI_CALLS=0
MAX_AI_CALLS=4
# Evidence is issued by the local server, never inferred from a client-side PASS flag.
EVIDENCE={}
class Handler(BaseHTTPRequestHandler):
 def reply(self,obj,status=200):
  raw=json.dumps(obj).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(raw)
 def permitted(self):
  return self.headers.get('Host') in (f'127.0.0.1:{PORT}',f'localhost:{PORT}')
 def do_GET(self):
  if not self.permitted():return self.reply({'error':'Local access only'},403)
  if self.path=='/api/config':return self.reply({'session':SESSION,'model':engine.MODEL,'remaining_local_ai_calls':MAX_AI_CALLS-AI_CALLS,'calendly':engine.CAL_DOC,'test':engine.TEST_DOC,'calendly_url':engine.CAL_URL})
  if self.path not in ('/','/index.html'):return self.reply({'error':'Not found'},404)
  raw=(ROOT/'index.html').read_bytes();self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");self.end_headers();self.wfile.write(raw)
 def do_POST(self):
  global AI_CALLS
  if not self.permitted() or self.headers.get('Origin') not in (f'http://127.0.0.1:{PORT}',f'http://localhost:{PORT}') or self.headers.get('X-Local-Session')!=SESSION:return self.reply({'error':'Local session required'},403)
  try:
   n=int(self.headers.get('Content-Length','0'))
   if not 0<n<=250000:raise ValueError('Request exceeds size limit')
   x=json.loads(self.rfile.read(n));action=self.path.split('/')[-1]
   if action=='analyze':
    use_ai=x.get('mode')=='local-ai'
    if use_ai:
     if AI_CALLS>=MAX_AI_CALLS:raise ValueError('Local model call limit reached (4 per server session). Restart or use offline analysis.')
     AI_CALLS+=1
    result=engine.analyze(x['doc'],x['app'],x['scope'],x.get('auth'),use_ai)
    return self.reply({'plan':result,'remaining_local_ai_calls':MAX_AI_CALLS-AI_CALLS})
   if action=='generate':return self.reply({'files':engine.generate(x['plan'])})
   if action=='validate':
    for key in [k for k,v in EVIDENCE.items() if v['id']==str(x['id'])]:del EVIDENCE[key]
    report=engine.validation(x['plan'],x['files'],x.get('scenario','normal'))
    if report['pass']:
     ticket=secrets.token_urlsafe(24);EVIDENCE[ticket]={'digest':report['digest'],'plan':engine.digest(x['plan']),'id':str(x['id']),'approved':False};report['ticket']=ticket
     if len(EVIDENCE)>100:EVIDENCE.pop(next(iter(EVIDENCE)))
    return self.reply({'report':report})
   if action in ('approve','release'):
    ticket=x.get('ticket');e=EVIDENCE.get(ticket)
    if not e or e['id']!=str(x['id']) or e['digest']!=engine.digest(x['files']) or e['plan']!=engine.digest(x['plan']):raise ValueError('Validation evidence is missing, stale or from another integration. Rerun tests.')
    if action=='approve':e['approved']=True;return self.reply({'approved':True})
    if not e['approved']:raise ValueError('Explicit approval required')
    del EVIDENCE[ticket];return self.reply({'released':True,'message':'Local release record only; no deployment or vendor API calls'})
   if action=='export':
    import io,zipfile,base64
    files=x['files'];expected=engine.generate(x['plan'])
    if not isinstance(files,dict) or set(files)!=set(expected) or any(not isinstance(v,str) or len(v)>engine.MAX_FILE for v in files.values()):raise ValueError('Invalid package')
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
     for name,code in files.items():z.writestr(name,code)
     z.writestr('plan.json',json.dumps(x['plan'],indent=2));z.writestr('README.txt','Generated draft only. Inject an authorized transport and secret at runtime. No live vendor calls have been verified. See PoC README for validation limitations.');z.writestr('mock_harness.py',(ROOT/'engine.py').read_text());z.writestr('run_mock_tests.py',"import json, pathlib, mock_harness\nroot=pathlib.Path(__file__).parent\np=json.loads((root/'plan.json').read_text())\nf={k:(root/k).read_text() for k in mock_harness.generate(p)}\nr=mock_harness.validation(p,f)\nprint(json.dumps(r,indent=2))\nraise SystemExit(0 if r['pass'] else 1)\n")
    return self.reply({'zip':base64.b64encode(buf.getvalue()).decode()})
   return self.reply({'error':'Unknown action'},404)
  except Exception as ex:
   msg=str(ex)[:500]
   if isinstance(ex,(ConnectionError,TimeoutError,engine.urllib.error.URLError)):msg='Local Ollama unavailable or timed out. Start the installed local model or select Offline analysis. No paid API was called.'
   return self.reply({'error':msg},400)
 def log_message(self,fmt,*args):pass
if __name__=='__main__':
 print(f'CloudEagle PoC: http://127.0.0.1:{PORT} — local only; no paid services. Ctrl+C to stop.',flush=True)
 server=HTTPServer(('127.0.0.1',PORT),Handler)
 if '--no-browser' not in sys.argv:threading.Timer(.5,lambda:webbrowser.open(f'http://127.0.0.1:{PORT}')).start()
 try:server.serve_forever()
 except KeyboardInterrupt:pass
 finally:server.server_close()
