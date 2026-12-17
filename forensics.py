import io, shutil, unicodedata
from PIL import Image, ImageOps
import numpy as np
import cv2
import pytesseract

IMAGE_TYPES=('png','jpg','jpeg','webp')
def unicode_findings(t):
    out=[]
    for i,c in enumerate(t):
        n=ord(c)
        if 0xE0100<=n<=0xE01EF or 0xE0020<=n<=0xE007F or n in (0x200b,0x2060,0xfeff) or 0x202a<=n<=0x202e or 0x2066<=n<=0x2069:
            out.append(f'Offset {i}: U+{n:04X} {unicodedata.name(c,"UNNAMED")}')
        if len(out)>=200: break
    return '\n'.join(out)

def image_views(data):
    with Image.open(io.BytesIO(data)) as im:
        if im.width*im.height>8_000_000: raise ValueError('Image exceeds 8 megapixels')
        rgba=im.convert('RGBA')
    rgb=Image.new('RGB',rgba.size,'white'); rgb.paste(rgba,mask=rgba.getchannel('A'))
    gray=ImageOps.grayscale(rgb)
    return {'Original':rgb,'Enhanced contrast':ImageOps.autocontrast(gray),'Red':rgba.getchannel('R'),'Green':rgba.getchannel('G'),'Blue':rgba.getchannel('B'),'Alpha':rgba.getchannel('A'),'Uncomposited RGB':rgba.convert('RGB'), **{f'{c} bit plane {bit}':Image.fromarray(((np.asarray(rgba.getchannel(c)) >> bit)&1).astype('uint8')*255) for c in 'RGB' for bit in (0,1)}}

def inspect_image(data):
    import hashlib, base64
    from PIL import ImageDraw
    views=image_views(data); findings=[]; warnings=[]; visible=[]; hidden=[]
    def add(kind,t,score,location,method,classification='Suspected concealment',confidence='Moderate',**extra):
        if t.strip(): findings.append(dict(kind=kind,text=t[:2000],score=score,location=location,method=method,classification=classification,confidence=confidence,**extra))
    with Image.open(io.BytesIO(data)) as im:
        for k,v in list(im.info.items())+[(f'EXIF {k}',v) for k,v in im.getexif().items()]:
            if isinstance(v,bytes) and ('xmp' in str(k).lower() or 'comment' in str(k).lower()): v=v[:8000].decode('utf-8',errors='replace')
            if isinstance(v,str):
                t=f'{k}: {v[:2000]}'; add('Image metadata',t,10,f'Image metadata: {k}','Metadata extraction','Recovered metadata','High'); hidden.append(t)
    seen=set(); original=views['Original']; w,h=original.size
    if shutil.which('tesseract'):
        for label in ('Original','Enhanced contrast','Red','Green','Blue','Uncomposited RGB','Alpha','Enhanced 2x'):
            view=views['Enhanced contrast'] if label=='Enhanced 2x' else views[label]
            scale=min(2, max(1,(8_000_000/(w*h))**0.5)) if label=='Enhanced 2x' else 1
            if scale>1: view=view.resize((int(w*scale),int(h*scale)))
            try: d=pytesseract.image_to_data(view,config='--psm 6',timeout=10,output_type=pytesseract.Output.DICT)
            except Exception: warnings.append('OCR failed: '+label); continue
            ids=[i for i,t in enumerate(d['text']) if t.strip() and float(d['conf'][i])>=30]
            if not ids: continue
            t=' '.join(d['text'][i] for i in ids); norm=' '.join(t.split()).casefold()
            if norm in seen: continue
            seen.add(norm)
            sx=view.width/w; sy=view.height/h
            box=[int(min(d['left'][i] for i in ids)/sx),int(min(d['top'][i] for i in ids)/sy),int(max(d['left'][i]+d['width'][i] for i in ids)/sx),int(max(d['top'][i]+d['height'][i] for i in ids)/sy)]
            lo,hi=ImageOps.grayscale(original).crop(tuple(box)).getextrema()
            if label=='Original' and hi-lo>20: visible.append(t); continue
            hidden.append(label+': '+t)
            preview=view.convert('RGB'); draw=ImageDraw.Draw(preview); draw.rectangle(tuple(int(v*(sx if j%2==0 else sy)) for j,v in enumerate(box)),outline='#795CFF',width=3)
            preview.thumbnail((900,600)); buf=io.BytesIO(); preview.save(buf,format='PNG')
            add('Low contrast OCR candidate' if hi-lo<=20 else 'Additional OCR text (candidate)',t,25,f'Image view: {label}; pixel bbox {box}','OCR with channel processing and word coordinates',confidence='Moderate',bbox=box,ocr_confidence=round(sum(float(d['conf'][i]) for i in ids)/len(ids),1),preview=base64.b64encode(buf.getvalue()).decode())
    else: warnings.append('Tesseract not installed; OCR skipped.')
    try:
        t,pts,_=cv2.QRCodeDetector().detectAndDecode(np.array(original))
        if t:
            hidden.append('QR payload: '+t); add('QR payload (untrusted)',t,15,'Image QR code','QR decoding without navigation','Recovered encoded content','High')
    except cv2.error: warnings.append('QR decoding failed.')
    from stego import analyze_planes
    for row in analyze_planes(views['Uncomposited RGB']):
        if row['random_like']:
            label=f"{row['channel']} bit plane {row['bit']}"
            add('Random-like bit-plane pattern',f"{label}: ones fraction {row['ones_fraction']}; transition fraction {row['transition_fraction']}; entropy {row['entropy']}",5,f"{label}; sampled pixel region {row['region']}",'Exploratory bit-plane balance and adjacency statistics','Suspected concealment','Low',statistics=row)
    warnings.append('Random-like bit planes can occur naturally in photographs, noise and compression. No payload is recovered by this statistical test.')
    warnings.append('OCR differences are candidates, not proof of concealment. Bit-plane statistics are exploratory, not a validated steganography detector.')
    return findings,visible,hidden,warnings

# Decode contiguous selector sequences as candidate byte streams, not commands.
import re
SELECTORS = re.compile('[\ufe00-\ufe0f\U000e0100-\U000e01ef]+')
def recover_unicode(text):
    out=[]
    for m in SELECTORS.finditer(text):
        if len(m.group())<3: continue
        raw=bytes(ord(c)-0xfe00 if ord(c)<=0xfe0f else ord(c)-0xe0100+16 for c in m.group())
        try: decoded=raw.decode('utf-8')
        except UnicodeDecodeError: continue
        if decoded and all(c.isprintable() or c in '\n\t' for c in decoded):
            out.append(dict(text=decoded, start=m.start(), end=m.end()))
    return out

def sanitize_unicode(text):
    for item in reversed(recover_unicode(text)):
        text=text[:item['start']]+text[item['end']:]
    return re.sub('[\u200b\u2060\ufeff\u202a-\u202e\u2066-\u2069]', '', text)
