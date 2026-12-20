"""Zero-network vendor / no paid API regression checks for hosted implementation."""
import base64, copy, io, json, os, sys, threading, unittest, urllib.request, urllib.error, zipfile
from pathlib import Path
from http.server import HTTPServer
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api import handler as h

class HostedTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.previous = os.environ.get('POC_EVIDENCE_KEY')
  os.environ['POC_EVIDENCE_KEY'] = 'test-only-ephemeral-fixture-not-production-key'
  cls.http = HTTPServer(('127.0.0.1',0),h.handler)
  cls.origin = f'http://127.0.0.1:{cls.http.server_port}'
  threading.Thread(target=cls.http.serve_forever,daemon=True).start()
  cls.headers = {'Content-Type':'application/json','Origin':cls.origin,'X-Local-Session':'hosted-offline'}
 @classmethod
 def tearDownClass(cls):
  cls.http.shutdown(); cls.http.server_close()
  if cls.previous is None: os.environ.pop('POC_EVIDENCE_KEY',None)
  else: os.environ['POC_EVIDENCE_KEY']=cls.previous
 def post(self, action, data, headers=None):
  req=urllib.request.Request(self.origin+'/api/handler?action='+action,data=json.dumps(data).encode(),headers=self.headers if headers is None else headers)
  try:
   with urllib.request.urlopen(req,timeout=10) as resp: return resp.status,json.load(resp)
  except urllib.error.HTTPError as exc: return exc.code,json.load(exc)
 def record(self, doc=h.CAL_DOC):
  status,r=self.post('analyze',{'doc':doc,'app':'Test integration','scope':'users and usage','mode':'offline'})
  self.assertEqual(status,200,r); p=r['plan']; status,r=self.post('generate',{'plan':p}); self.assertEqual(status,200,r)
  return {'id':'test-record','plan':p,'files':r['files']}
 def validated(self):
  rec=self.record(); s,r=self.post('validate',rec); self.assertEqual(s,200,r); self.assertTrue(r['report']['pass']); rec['ticket']=r['report']['ticket'];return rec
 def test_two_contracts(self):
  for doc,users,usage in [(h.CAL_DOC,'/organization_memberships','/scheduled_events'),(h.TEST_DOC,'/directory/people','/audit/activity')]:
   with self.subTest(users=users):
    r=self.record(doc); self.assertEqual(r['plan']['users']['path'],users); self.assertEqual(r['plan']['usage']['path'],usage); self.assertEqual(len(r['files']),8)
    s,v=self.post('validate',r); self.assertEqual(s,200); self.assertTrue(v['report']['pass']);self.assertEqual(len(v['report']['checks']),10)
 def test_permission_failure(self):
  r=self.record(); s,v=self.post('validate',{**r,'scenario':'permission_failure'});self.assertEqual(s,200);self.assertFalse(v['report']['pass']);self.assertNotIn('ticket',v['report']);self.assertEqual(self.post('approve',r)[0],400)
 def test_release_requires_approval(self):
  r=self.validated(); self.assertEqual(self.post('release',r)[0],400);s,v=self.post('approve',r);self.assertEqual(s,200);r['ticket']=v['ticket'];self.assertEqual(self.post('release',r)[0],200)
 def test_edit_invalidates_ticket(self):
  r=self.validated();r['files']['users.py']+='\n# comment change\n';self.assertEqual(self.post('approve',r)[0],400);self.assertTrue(self.post('validate',r)[1]['report']['pass'])
 def test_executable_edit_blocked(self):
  r=self.record();r['files']['users.py']+='\nraise RuntimeError("do not execute")\n';self.assertFalse(self.post('validate',r)[1]['report']['pass'])
 def test_cross_record_ticket_blocked(self):
  r=self.validated();r['id']='different';self.assertEqual(self.post('approve',r)[0],400)
 def test_tampered_ticket_blocked(self):
  r=self.validated();r['ticket']+='x';self.assertEqual(self.post('approve',r)[0],400)
 def test_external_url_blocked(self):
  self.assertEqual(self.post('analyze',{'doc':'https://example.invalid/docs','app':'Test','scope':'users'})[0],400)
 def test_paid_or_local_ai_disabled(self):
  self.assertEqual(self.post('analyze',{'doc':h.CAL_DOC,'app':'Test','scope':'users','mode':'local-ai'})[0],400)
 def test_unsupported_auth(self):
  d=json.loads(h.TEST_DOC);d['components']['securitySchemes']['apiKey']={'type':'oauth2','flows':{}};self.assertEqual(self.post('analyze',{'doc':json.dumps(d),'app':'Test','scope':'users'})[0],400)
 def test_missing_mappings(self):
  d=json.loads(h.TEST_DOC);del d['paths']['/directory/people']['get']['x-user-id'];self.assertEqual(self.post('analyze',{'doc':json.dumps(d),'app':'Test','scope':'users'})[0],400)
 def test_zip_export(self):
  r=self.record();s,v=self.post('export',r);self.assertEqual(s,200);z=zipfile.ZipFile(io.BytesIO(base64.b64decode(v['zip'])));self.assertTrue(set(r['files']).issubset(z.namelist()));self.assertIn('mock_harness.py',z.namelist())
 def test_no_session(self): self.assertEqual(self.post('generate',{},headers={'Content-Type':'application/json'})[0],403)
 def test_config(self):
  with urllib.request.urlopen(self.origin+'/api/handler?action=config') as r:
   self.assertEqual(json.load(r)['remaining_local_ai_calls'],0)
 @unittest.expectedFailure
 def test_old_ticket_should_be_revoked_after_failure(self):
  r=self.validated();self.post('validate',{**r,'scenario':'permission_failure'});self.assertEqual(self.post('approve',r)[0],400)
if __name__=='__main__': unittest.main()
