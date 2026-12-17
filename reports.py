import io, base64
from pathlib import Path
from reportlab.platypus import Image
from reportlab.lib import colors
from xml.sax.saxutils import escape
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4

def pdf_report(r):
    buf=io.BytesIO(); styles=getSampleStyleSheet(); story=[]
    def add(t,style='BodyText'):
        # Escape all untrusted content; never interpret document text as markup.
        t=''.join(c if c.isprintable() or c=='\n' else ' ' for c in str(t))
        for line in t.splitlines() or ['']:
            story.append(Paragraph(escape(line),styles[style]))
    logo=Image(str(Path(__file__).resolve().parent/'assets'/'Primary_Light.png')); logo.drawHeight=45; logo.drawWidth=45*logo.imageWidth/logo.imageHeight; story.append(logo)
    styles['Heading2'].textColor=colors.HexColor('#795CFF')
    add('PENSERAS','Title'); add('Local security assessment | v0.5.0')
    add('Source: '+r['name']); add('Heuristic risk: '+str(r['score'])+'/100')
    add('SHA-256: '+r.get('sha256','Not recorded'))
    add('Concealed text is not proof of malicious intent. A low score does not establish safety.')
    add('Extracted concealed text (untrusted)','Heading2'); add(r['hidden'] or 'None detected')
    add('Findings','Heading2')
    for f in r['findings']:
        add(f['kind']+' | '+f.get('source',r['name'])); add(f['text'])
        for key in ('location','method','assessment','classification','confidence'): add(key.title()+': '+f.get(key,'Not recorded'))
        if f.get('preview'):
            pic=Image(io.BytesIO(base64.b64decode(f['preview']))); pic.drawWidth=min(420,pic.imageWidth); pic.drawHeight=pic.drawWidth*pic.imageHeight/pic.imageWidth; story.append(pic)
    add('Limitations','Heading2')
    for w in r['warnings']: add(w)
    SimpleDocTemplate(buf,pagesize=A4).build(story); return buf.getvalue()
