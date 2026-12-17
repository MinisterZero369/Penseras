from forensics import IMAGE_TYPES, unicode_findings, inspect_image, recover_unicode
import re, io, email, zipfile, hashlib
from email import policy
from bs4 import BeautifulSoup
import fitz
from docx import Document
PAT=re.compile(r'ignore (?:all |any |the )?(?:previous|prior|system) instructions|reveal (?:the |your )?system prompt|send (?:all |the )?(?:credentials|passwords|secrets)|bypass (?:security|verification)|do not tell the user',re.I)
ZERO=re.compile('[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]')
def scan(data,name,depth=0):
 if len(data)>10_000_000: raise ValueError("Input exceeds 10 MB")
 findings=[]; visible=[]; hidden=[]; warnings=[]; location="Text body"
 def add(kind,t,score,loc=None):
  if t.strip(): findings.append(dict(kind=kind,text=t[:2000],score=score,location=loc or location))
 def inspect(t,reason=None):
  if not t.strip(): return
  (hidden if reason else visible).append(t)
  if reason: add(reason,t,35)
  for item in recover_unicode(t):
   decoded=item["text"]; loc=f"{location}, character offsets {item['start']}–{item['end']-1}"
   hidden.append(decoded); add("Recovered Unicode payload",decoded,35,loc)
   if PAT.search(decoded): add("Suspicious AI instruction",decoded,65,loc)
  u=unicode_findings(t)
  if u: add('Unicode forensic indicators',u,20)
  if ZERO.search(t): add('Invisible Unicode',t,20)
  if PAT.search(ZERO.sub('',t)): add('Suspicious AI instruction',t,65 if reason else 40)
 def html(s):
  nonlocal location
  soup=BeautifulSoup(s,'html.parser')
  if soup.find('style') or soup.find('link',rel='stylesheet'): warnings.append('Stylesheet rules are not evaluated; inline styles only.')
  for idx,n in enumerate(soup.find_all(string=True),1):
   location=f"HTML text node {idx}, <{n.parent.name}>"
   if n.parent.name in ('script','style','head','title') or isinstance(n, __import__('bs4').Comment): continue
   reason=None; fg=None; bg=None
   for p in [n.parent,*n.parent.parents]:
    st=dict((a.strip().lower(),b.strip().lower().replace(' ','')) for a,b in re.findall(r'([\w-]+)\s*:\s*([^;]+)',p.get('style','')))
    st={k:v.replace('!important','') for k,v in st.items()}
    fg=fg or st.get('color'); bg=bg or st.get('background-color') or st.get('background')
    if p.has_attr('hidden') or st.get('display')=='none' or st.get('visibility')=='hidden' or st.get('opacity')=='0' or st.get('color')=='transparent' or re.fullmatch(r'0(?:px|pt|em|rem|%)?',st.get('font-size','')): reason='Hidden HTML text'
    if re.search(r'-\d{3,}(?:px|em)',st.get('left','')+' '+st.get('top','')): reason='Off-screen positioning'
   def color(v):
    v={'white':'#ffffff','black':'#000000','#fff':'#ffffff','#000':'#000000','rgb(255,255,255)':'#ffffff','rgb(0,0,0)':'#000000'}.get(v,v)
    if v and re.fullmatch(r'#[0-9a-f]{6}',v):
     c=[int(v[i:i+2],16)/255 for i in (1,3,5)]; return sum(w*(x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4) for w,x in zip((.2126,.7152,.0722),c))
   a,b=color(fg or 'black'),color(bg or 'white')
   if a is not None and b is not None and (max(a,b)+.05)/(min(a,b)+.05)<1.5: reason=reason or 'Very low contrast text (estimated)'
   inspect(str(n),reason)
 ext=name.lower().rsplit('.',1)[-1]
 if ext in IMAGE_TYPES:
  ff,vv,hh,ww=inspect_image(data); findings.extend(ff); visible.extend(vv); hidden.extend(hh); warnings.extend(ww)
  for t in vv+hh:
   if PAT.search(t):
    match=next((f for f in ff if f['text'] in t),None)
    add('Suspicious AI instruction',t,40,match['location'] if match else 'Image OCR / extracted content')
 elif ext in ('html','htm'): html(data.decode('utf-8',errors='replace'))
 elif ext=='eml':
  msg=email.message_from_bytes(data,policy=policy.default)
  for idx,part in enumerate(msg.walk(),1):
   location=f"Email MIME part {idx}"
   if part.get_content_disposition()=='attachment' or part.get_filename():
    filename=part.get_filename() or 'attachment'
    payload=part.get_payload(decode=True)
    if depth or not payload or len(payload)>5_000_000 or filename.lower().rsplit('.',1)[-1] not in ('html','htm','pdf','docx','txt')+IMAGE_TYPES:
     warnings.append('Attachment skipped: '+filename); continue
    try:
     child=scan(payload,filename,depth+1)
     findings.extend(dict(f,source=filename,location=f'Attachment {filename} / '+f.get('location','unknown')) for f in child['findings'])
     if child['hidden']: hidden.append('Attachment: '+filename+'\n'+child['hidden'])
     if child['visible']: visible.append('Attachment: '+filename+'\n'+child['visible'])
     warnings.extend(child['warnings'])
    except Exception: warnings.append('Attachment could not be parsed: '+filename)
    continue
   if part.get_content_type() in ('text/html','text/plain'):
    s=part.get_content(); html(s) if part.get_content_type()=='text/html' else inspect(s)
 elif ext=='pdf':
  with fitz.open(stream=data,filetype='pdf') as doc:
   if doc.is_encrypted: raise ValueError('Encrypted PDF unsupported')
   if len(doc)>100: warnings.append('Only first 100 pages scanned.')
   for page in list(doc)[:100]:
    for idx,span in enumerate(page.get_texttrace(),1):
     location=f"PDF page {page.number+1}, span {idx}, bbox {span.get('bbox')}"
     t=''.join(chr(c[0]) for c in span['chars'] if 0<=c[0]<=0x10ffff)
     reason='Invisible PDF text' if span['type']==3 or span.get('opacity',1)<=0.05 else None
     if not reason and span.get('color') in ((1.0,1.0,1.0),): reason='White PDF text (background unverified)'
     if not reason and span.get('size',99)<1: reason='Tiny PDF text'
     inspect(t,reason)
   warnings.append('PDF backgrounds, images and overlapping objects are not fully analyzed.')
 elif ext=='docx':
  with zipfile.ZipFile(io.BytesIO(data)) as z:
   if sum(i.file_size for i in z.infolist())>50_000_000: raise ValueError('Expanded document too large')
  doc=Document(io.BytesIO(data))
  for pi,p in enumerate(list(doc.paragraphs)+[p for table in doc.tables for row in table.rows for cell in row.cells for p in cell.paragraphs],1):
   for ri,r in enumerate(p.runs,1):
    location=f"Word paragraph {pi} (body/table traversal), run {ri}"
    inspect(r.text,'Hidden or white Word text' if r.font.hidden or str(r.font.color.rgb)=='FFFFFF' else None)
  warnings.append('Word inherited styles, headers, embedded objects and images not fully analyzed.')
 elif ext=='txt': inspect(data.decode('utf-8',errors='replace'))
 else: raise ValueError('Unsupported file type')
 for f in findings:
  f.setdefault("source",name)
  f.setdefault("location",location)
  kind=f["kind"]
  f.setdefault("method", "UTF-8 candidate decoding of variation selector bytes" if kind=="Recovered Unicode payload" else "Rule-based instruction matching" if kind=="Suspicious AI instruction" else "Unicode code-point inspection" if "Unicode" in kind else "Document formatting inspection")
  if "HTML text node" in f["location"] and kind!="Suspicious AI instruction": f["method"]="HTML inline CSS and visibility inspection"
  f.setdefault("classification", "Potentially malicious instruction" if kind=="Suspicious AI instruction" else "Confirmed concealed content" if kind in ("Recovered Unicode payload","Hidden or white Word text") else "Suspected concealment")
  f.setdefault("confidence", "High" if kind=="Recovered Unicode payload" else "Not calibrated")
  f["assessment"]="Instruction may attempt to override AI controls or expose sensitive information; review context" if kind=="Suspicious AI instruction" else "Recovered content; concealment alone does not prove malicious intent" if kind=="Recovered Unicode payload" else "Forensic indicator; may have legitimate uses; review evidence"
  if kind=='Random-like bit-plane pattern': f['assessment']='Random-like pixel statistics may warrant review, but natural noise and compression can produce the same pattern; no payload recovered.'
 score=min(100,sum(sorted({f['kind']:f['score'] for f in findings}.values(),reverse=True)))
 return dict(sha256=hashlib.sha256(data).hexdigest(),score=score,findings=findings,visible='\n'.join(visible)[:30000],hidden='\n'.join(hidden)[:30000],warnings=list(dict.fromkeys(warnings)))
