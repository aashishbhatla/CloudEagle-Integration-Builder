"""Zero-cost regression tests. Run: python3 -m unittest -v test_poc.py."""
import copy, json, unittest, threading, urllib.request, urllib.error, io, zipfile, base64, tempfile, subprocess, sys
import engine, server
from http.server import HTTPServer

class EngineTests(unittest.TestCase):
 def plan(self,app='Calendly',doc=engine.CAL_URL):return engine.analyze(doc,app,'users and usage')
 def test_two_distinct_contracts(self):
  for app,doc,users,usage in [('Calendly',engine.CAL_URL,'/organization_memberships','/scheduled_events'),('Test Workspaces',engine.TEST_DOC,'/directory/people','/audit/activity')]:
   with self.subTest(app=app):
    p=self.plan(app,doc);self.assertEqual(p['users']['path'],users);self.assertEqual(p['usage']['path'],usage)
    f=engine.generate(p);self.assertEqual(len(f),8);r=engine.validation(p,f);self.assertTrue(r['pass'],r);self.assertEqual(len(r['checks']),10);self.assertEqual(len(r['users']),2);self.assertEqual(sum(r['usage'].values()),2)
 def test_permission_failure_blocks(self):
  p=self.plan();self.assertFalse(engine.validation(p,engine.generate(p),'permission_failure')['pass'])
 def test_edited_logic_blocked_not_executed(self):
  p=self.plan();f=engine.generate(p);f['users.py']+='\nraise Exception("MUST NOT EXECUTE")\n';r=engine.validation(p,f);self.assertFalse(r['pass']);self.assertEqual(len(r['checks']),2)
 def test_comment_edit_allowed(self):
  p=self.plan();f=engine.generate(p);f['users.py']+='\n# Safe comment change\n';self.assertTrue(engine.validation(p,f)['pass'])
 def test_incomplete_documentation(self):
  d=json.loads(engine.TEST_DOC);del d['paths']['/directory/people']['get']['x-user-id'];self.assertRaises(ValueError,self.plan,'Test',json.dumps(d))
 def test_unknown_url_never_fetched(self):self.assertRaises(ValueError,self.plan,'Test','https://example.invalid/docs')
 def test_malformed_and_oversize_rejected(self):
  for d in ['{','x'*60001,'{}']:self.assertRaises(ValueError,self.plan,'Test',d)
 def test_unsupported_auth(self):
  d=json.loads(engine.TEST_DOC);d['components']['securitySchemes']['apiKey']={'type':'oauth2','flows':{}};self.assertRaises(ValueError,self.plan,'Test',json.dumps(d))

class HttpTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.http=HTTPServer(('127.0.0.1',0),server.Handler);server.PORT=cls.http.server_port;cls.origin=f'http://127.0.0.1:{server.PORT}';cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.thread.start();cls.config=json.load(urllib.request.urlopen(cls.origin+'/api/config'));cls.headers={'Content-Type':'application/json','Origin':cls.origin,'X-Local-Session':cls.config['session']}
 @classmethod
 def tearDownClass(cls):cls.http.shutdown();cls.http.server_close()
 def post(self,action,obj,headers=None):
  req=urllib.request.Request(self.origin+'/api/'+action,data=json.dumps(obj).encode(),headers=headers if headers is not None else self.headers)
  try:
   with urllib.request.urlopen(req,timeout=10) as f:return f.status,json.load(f)
  except urllib.error.HTTPError as e:return e.code,json.load(e)
 def setup_record(self,id='test-record'):
  status,resp=self.post('analyze',{'app':'Calendly','doc':engine.CAL_URL,'scope':'users and usage','mode':'offline'});self.assertEqual(status,200,resp);p=resp['plan'];status,resp=self.post('generate',{'plan':p});self.assertEqual(status,200,resp);return {'id':id,'plan':p,'files':resp['files']}
 def test_http_ui_served(self):
  with urllib.request.urlopen(self.origin) as resp:self.assertEqual(resp.status,200);self.assertIn(b'Run actual mock tests',resp.read());self.assertIn("connect-src 'self'",resp.headers['Content-Security-Policy'])
 def test_approval_release_and_replay(self):
  obj=self.setup_record();self.assertEqual(self.post('release',obj)[0],400);s,r=self.post('validate',obj);self.assertEqual(s,200);self.assertTrue(r['report']['pass']);obj['ticket']=r['report']['ticket'];self.assertEqual(self.post('release',obj)[0],400);self.assertEqual(self.post('approve',{**obj,'id':'other'})[0],400);edited=copy.deepcopy(obj);edited['files']['users.py']+='\n# edit\n';self.assertEqual(self.post('approve',edited)[0],400);self.assertEqual(self.post('approve',obj)[0],200);self.assertEqual(self.post('release',obj)[0],200);self.assertEqual(self.post('release',obj)[0],400)
 def test_failure_invalidates_old_evidence(self):
  obj=self.setup_record('failure');_,r=self.post('validate',obj);obj['ticket']=r['report']['ticket'];_,r=self.post('validate',{**obj,'scenario':'permission_failure'});self.assertFalse(r['report']['pass']);self.assertEqual(self.post('approve',obj)[0],400)
 def test_export_zip_and_executable_tests(self):
  obj=self.setup_record('export');status,r=self.post('export',obj);self.assertEqual(status,200,r);z=zipfile.ZipFile(io.BytesIO(base64.b64decode(r['zip'])));self.assertEqual(len([n for n in z.namelist() if n in obj['files']]),8)
  with tempfile.TemporaryDirectory() as d:
   z.extractall(d);result=subprocess.run([sys.executable,'test_integration.py'],cwd=d,capture_output=True,text=True,timeout=10);self.assertEqual(result.returncode,0,result.stderr+result.stdout);self.assertTrue(json.loads(result.stdout)['pass'])
 def test_reject_nonlocal_session(self):self.assertEqual(self.post('generate',{},headers={'Content-Type':'application/json','Origin':'https://example.invalid'})[0],403)
 def test_ai_hard_cap_without_inference(self):
  old=server.AI_CALLS;server.AI_CALLS=server.MAX_AI_CALLS
  try:self.assertEqual(self.post('analyze',{'mode':'local-ai'})[0],400)
  finally:server.AI_CALLS=old
if __name__=='__main__':unittest.main(verbosity=2)
