import sys, json, io, base64
from pathlib import Path
from PIL import Image
Image.MAX_IMAGE_PIXELS=16_000_000
import warnings
warnings.simplefilter('error',Image.DecompressionBombWarning)
from deep import investigate
from forensics import image_views
from stego import analyze_planes
mode,path,name,output=sys.argv[1:]; data=Path(path).read_bytes()
if mode=='scan': result=investigate(data,name)
else:
    views=image_views(data); out={}
    for k,v in views.items():
        v=v.copy(); v.thumbnail((900,600)); b=io.BytesIO(); v.save(b,format='PNG'); out[k]=base64.b64encode(b.getvalue()).decode()
    result=dict(views=out,stats=analyze_planes(views['Uncomposited RGB']))
with open(output, "x", encoding="utf-8") as handle:
    json.dump(result, handle, ensure_ascii=True, allow_nan=False)
