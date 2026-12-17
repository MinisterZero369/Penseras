import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from stego import analyze_planes
from PIL import Image
import numpy as np
class StatsTests(unittest.TestCase):
 def test_flat(self):
  self.assertFalse(any(r['random_like'] for r in analyze_planes(Image.new('RGB',(128,128),'white'))))
 def test_noise(self):
  a=np.random.default_rng(42).integers(0,256,(128,128,3),dtype=np.uint8)
  self.assertTrue(all(r['random_like'] for r in analyze_planes(Image.fromarray(a))))
 def test_small(self):
  self.assertFalse(any(r['random_like'] for r in analyze_planes(Image.new('RGB',(1,1)))))
if __name__=='__main__': unittest.main()
