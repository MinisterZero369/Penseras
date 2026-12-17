import io, zipfile, hashlib, re
from scanner import scan
from xml.etree import ElementTree as ET
import fitz

def investigate(data,name):
    r=scan(data,name); r['name']=name; r['components']=[dict(name=name,status='Inspected',sha256=r['sha256'])]; budget=20_000_000
    def child(payload,path,filename):
        nonlocal budget
        c=dict(name=path,sha256=hashlib.sha256(payload).hexdigest(),status='Skipped'); r['components'].append(c)
        if len(r['components'])>25 or len(payload)>budget or len(payload)>5_000_000: return
        budget-=len(payload)
        try:
            s=scan(payload,filename); c['status']='Inspected'; c['findings']=len(s['findings'])
            for f in s['findings']:
                f['location']=path+' / '+f['location']; r['findings'].append(f)
            if s['hidden']: r['hidden']+='\n'+path+': '+s['hidden']
            r['warnings'] += [path+': '+w for w in s['warnings']]
        except Exception as e: c['status']='Failed'; r['warnings'].append(path+': '+str(e))
    if name.lower().endswith('.docx'):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for p in z.namelist():
                if p.startswith(('word/media/','word/embeddings/')) and not p.endswith('/'):
                    child(z.read(p),p,p)
                elif re.match(r'word/(header\d+|footer\d+|comments)\.xml$',p) or p.startswith('docProps/') and p.endswith('.xml') or p.endswith('.rels'):
                    root=ET.fromstring(z.read(p)); text='\n'.join(t.text for t in root.iter() if t.text and t.text.strip())
                    links=[t.attrib.get('Target','') for t in root.iter() if t.attrib.get('TargetMode')=='External']
                    child((text+'\n'+'\n'.join(links)).encode(),p,p+'.txt')
                    for link in links: r['findings'].append(dict(kind='External relationship',text=link,location=p,method='Relationship XML inspection',assessment='External destination may be contacted by a downstream application; review before opening.',classification='Review indicator',confidence='High',score=5))
    elif name.lower().endswith('.pdf'):
        with fitz.open(stream=data,filetype='pdf') as d:
            seen=set()
            for page in list(d)[:100]:
                for im in page.get_images():
                    x=im[0]
                    if x in seen: continue
                    seen.add(x); obj=d.extract_image(x)
                    if obj: child(obj['image'],f'PDF page {page.number+1} / image xref {x}', 'image.'+obj['ext'])
                for a in page.annots() or []: child(str(a.info).encode(),f'PDF page {page.number+1} / annotation {a.xref}','annotation.txt')
            child(str(d.metadata).encode(),'PDF metadata','metadata.txt')
            for n in d.embfile_names(): child(d.embfile_get(n),'PDF attachment / '+n,n)
    for f in r['findings']:
        if f['kind']=='Hidden or white Word text': f['assessment']='Text formatting may conceal content from readers while leaving it available to AI document parsers. Review before AI processing.'
    r['score']=min(100,sum({f['kind']:f['score'] for f in r['findings']}.values())); r['warnings']=list(dict.fromkeys(r['warnings'])); return r
