import sys, unittest, hashlib, shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scanner import scan
from forensics import image_views
from reports import pdf_report
import fitz
class ImageTests(unittest.TestCase):
 def test_views(self):
  data=(Path(__file__).parent/'faint_text.png').read_bytes()
  self.assertIn('R bit plane 0',image_views(data))
  r=scan(data,'faint_text.png'); self.assertEqual(r['sha256'],hashlib.sha256(data).hexdigest())
  if shutil.which('tesseract'):
   f=next(f for f in r['findings'] if 'bbox' in f); self.assertIn('Penseras',f['text']); self.assertIn('preview',f)
   with fitz.open(stream=pdf_report(dict(r,name='faint_text.png')),filetype='pdf') as d:
    self.assertIn('SHA-256', ''.join(p.get_text() for p in d))
 def test_html_method(self):
  r=scan(b'<p style="color:white">Hello</p>','test.html'); self.assertIn('CSS',r['findings'][0]['method'])
if __name__=='__main__': unittest.main()
