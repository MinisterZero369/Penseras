import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scanner import scan
from forensics import recover_unicode,sanitize_unicode
from reports import pdf_report
import fitz
T=Path(__file__).parent
class Tests(unittest.TestCase):
 def test_word(self):
  p=T/'AI_Shield_Bob_Test.docx'; r=scan(p.read_bytes(),p.name)
  self.assertIn('hello bob, i am hidden in your document',r['hidden']); self.assertEqual(r['score'],35)
  self.assertIn('Word paragraph',r['findings'][0]['location'])
  with fitz.open(stream=pdf_report(dict(r,name=p.name)),filetype='pdf') as d: self.assertIn('Location:', ''.join(p.get_text() for p in d))
 def test_unicode(self):
  # Decoder-only fixture: harmless synthetic bytes, no attack instructions.
  t='😊'+''.join(map(chr,[0xe0138,0xe0155,0xe015c,0xe015c,0xe015f]))
  self.assertEqual(recover_unicode(t)[0]['text'],'Hello')
  self.assertEqual(sanitize_unicode(t),'😊'); self.assertEqual(sanitize_unicode('❤️'),'❤️')
  self.assertIn('Hello',scan(t.encode(),'test.txt')['hidden'])
 def test_image(self):
  p=T/'faint_text.png'; r=scan(p.read_bytes(),p.name)
  import shutil
  if shutil.which('tesseract'): self.assertIn('Penseras',r['hidden'])
 def test_html(self):
  r=scan(b'<p style="color:white">Hello Bob</p>','test.html'); self.assertIn('Hello Bob',r['hidden']); self.assertIn('HTML text node',r['findings'][0]['location'])
if __name__=='__main__': unittest.main()
