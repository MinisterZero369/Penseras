import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class WorkerProtocol(unittest.TestCase):
 def test_fixtures(self):
  for name in ('ai_shield_bob_test.docx','deep_document.docx','faint_text.png','metadata.png','unicode.txt','noise_control.png','flat_control.png'):
   for mode in (('scan','image') if name.endswith('.png') else ('scan',)):
    with self.subTest(name=name,mode=mode), tempfile.TemporaryDirectory() as tmp:
     out=Path(tmp)/'result.json'
     env={k:v for k,v in os.environ.items() if k in ('PATH','LANG','LC_ALL','SYSTEMROOT','TESSDATA_PREFIX')}; env.update(PYTHONIOENCODING='utf-8',OPENBLAS_NUM_THREADS='1',OMP_THREAD_LIMIT='1')
     subprocess.run([sys.executable,str(ROOT/'worker.py'),mode,str(ROOT/'tests'/name),name,str(out)],env=env,check=True,stdout=subprocess.DEVNULL,timeout=90)
     r=json.loads(out.read_text()); json.dumps(r,allow_nan=False)
     if mode=='scan':
      self.assertIn('findings',r)
      if name=='ai_shield_bob_test.docx': self.assertIn('hello bob, i am hidden in your document',r['hidden'])
     else: self.assertIn('Original',r['views']); self.assertEqual(len(r['stats']),6)
