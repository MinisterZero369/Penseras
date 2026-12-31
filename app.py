import os, json, io, base64, subprocess, sys, tempfile, threading, uuid, logging
from pathlib import Path
from flask import Flask, request, jsonify, send_from_directory, Response, g
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from reports import pdf_report
from storage import load,save,clear
app=Flask(__name__,static_folder='ui',static_url_path='/ui')
app.config['MAX_CONTENT_LENGTH']=11_000_000
WEB=os.getenv('PENSERAS_MODE')=='web'
URL=os.getenv('SUPABASE_URL','').rstrip('/')
KEY=os.getenv('SUPABASE_ANON_KEY','')
ORIGIN=os.getenv('PUBLIC_ORIGIN','').rstrip('/')
ORIGINS={x.strip().rstrip('/') for x in (ORIGIN+','+os.getenv('PUBLIC_ORIGINS','https://penseras.com,https://penseras.netlify.app')).split(',') if x.strip()}
app.logger.setLevel(logging.INFO)
if WEB and not (URL.startswith('https://') and KEY and ORIGIN.startswith('https://')): raise RuntimeError('Web configuration missing')
slots=threading.BoundedSemaphore(1)
def remote(path,method='GET',body=None,token=None):
    headers={'apikey':KEY,'Authorization':'Bearer '+(token or g.token),'Content-Type':'application/json','Prefer':'return=minimal'}
    with urlopen(Request(URL+path,data=None if body is None else json.dumps(body).encode(),headers=headers,method=method),timeout=15) as r:
        b=r.read(); return json.loads(b) if b else None
@app.before_request
def guard():
    if not WEB and request.host.split(':')[0] not in ('127.0.0.1','localhost'): return 'Local only',403
    if request.method=='POST' and request.headers.get('Origin') not in ({None}|ORIGINS if WEB else {None,'http://127.0.0.1:8765','http://localhost:8765'}): return jsonify(error='Forbidden origin'),403
    if WEB and request.path.startswith('/api/') and request.path not in ('/api/config','/api/health'):
        token=request.headers.get('Authorization','')
        if not token.startswith('Bearer '): return jsonify(error='Sign in required'),401
        g.token=token[7:]
        try: g.uid=remote('/auth/v1/user')['id']
        except Exception: return jsonify(error='Session invalid or authentication unavailable'),401
@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options']='nosniff'; r.headers['Referrer-Policy']='no-referrer'; r.headers['X-Frame-Options']='DENY'
    r.headers['Content-Security-Policy']="default-src 'self'; img-src 'self' data:; connect-src 'self'"+(' '+URL if WEB else '')+"; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    if request.path.startswith('/api/'): r.headers['Cache-Control']='no-store'
    return r
@app.get('/api/config')
def config(): return jsonify(web=WEB,url=URL if WEB else '',key=KEY if WEB else '')
@app.get('/api/health')
def health(): return jsonify(ok=True,version='0.5.4')
@app.get('/')
def home(): return app.send_static_file('index.html')
@app.get('/assets/<path:name>')
def assets(name): return send_from_directory(Path(__file__).parent/'assets',name)
def records():
    if not WEB: return load()
    return [dict(x['result'],record_id=x['id']) for x in remote('/rest/v1/penseras_scans?select=id,result&order=created_at.asc,id.asc&limit=100')]
def diagnostic(ref,stage,exc=None,**fields):
    # Never log uploaded content, credentials, filenames or upstream response bodies.
    app.logger.warning('scan_ref=%s stage=%s exception=%s fields=%s',ref,stage,type(exc).__name__ if exc else '-',fields)

def work(mode):
    ref=uuid.uuid4().hex[:12]
    if not slots.acquire(False): return jsonify(error='Scanner busy; retry shortly'),429
    stage='upload'
    try:
        f=request.files.get('file')
        if not f: return jsonify(error='Select a file first'),400
        data=f.read(10_000_001)
        if len(data)>10_000_000: return jsonify(error='File exceeds 10 MB'),413
        stage='worker_launch'
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'input'; p.write_bytes(data)
            # Resolve worker relative to this module, not the process working directory.
            worker=Path(__file__).resolve().parent/'worker.py'
            env={k:v for k,v in os.environ.items() if k in ('PATH','LANG','LC_ALL','SYSTEMROOT','TESSDATA_PREFIX','OPENBLAS_NUM_THREADS','OMP_THREAD_LIMIT')}
            env.update(PYTHONIOENCODING='utf-8',OPENBLAS_NUM_THREADS='1',OMP_THREAD_LIMIT='1')
            output=Path(tmp)/"result.json"
            result=subprocess.run([sys.executable,str(worker),mode,str(p),Path(f.filename).name[:250],str(output)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90,env=env)
            if result.returncode:
                diagnostic(ref,'worker_exit',returncode=result.returncode)
                return jsonify(error='File processing failed. Reference: '+ref),422
            stage='worker_result'
            if not output.is_file():
                diagnostic(ref,stage,missing_result=True)
                return jsonify(error='Worker produced no result. Reference: '+ref),500
            with output.open('rb') as handle:
                payload=handle.read(12_000_001)
            if len(payload)>12_000_000: return jsonify(error='Evidence exceeds result limit'),422
            stage='worker_decode'
            r=json.loads(payload.decode('utf-8'))
            json.dumps(r,allow_nan=False)
            if not isinstance(r,dict) or not ({'findings','score','hidden','warnings'} if mode=='scan' else {'views','stats'}).issubset(r):
                raise ValueError('Invalid worker result structure')
        if mode=='scan':
            stage='storage'
            try:
                if WEB: remote('/rest/v1/penseras_scans','POST',{'user_id':g.uid,'result':r})
                else: save(r)
            except Exception as e:
                diagnostic(ref,stage,e,http_status=getattr(e,'code',None))
                r['storage_warning']='Scan completed but history could not be saved. Reference: '+ref
        app.logger.info('scan_ref=%s mode=%s completed',ref,mode)
        return jsonify(r)
    except subprocess.TimeoutExpired as e:
        diagnostic(ref,stage,e); return jsonify(error='Scan exceeded time limit. Reference: '+ref),422
    except Exception as e:
        diagnostic(ref,stage,e); return jsonify(error='Scan failed at '+stage+'. Reference: '+ref),500
    finally: slots.release()
@app.post('/api/scan')
def run(): return work('scan')
@app.post('/api/image')
def image(): return work('image')
@app.get('/api/history')
def history(): return jsonify(records())
@app.post('/api/clear')
def wipe():
    if WEB: remote('/rest/v1/penseras_scans?user_id=eq.'+g.uid,'DELETE')
    else: clear()
    return jsonify(ok=True)
@app.get('/api/report/<identifier>')
def report(identifier):
    if WEB:
        import uuid
        try: identifier=str(uuid.UUID(identifier))
        except ValueError: return 'Not found',404
        rows=remote('/rest/v1/penseras_scans?select=result&id=eq.'+identifier); row=rows[0]['result'] if rows else None
    else:
        rows=load(); row=rows[int(identifier)] if identifier.isdigit() and int(identifier)<len(rows) else None
    if row is None: return 'Not found',404
    return Response(pdf_report(row),mimetype='application/pdf',headers={'Content-Disposition':'attachment; filename=Penseras-report.pdf'})
@app.post('/api/unicode')
def uni():
    from forensics import unicode_findings,recover_unicode,sanitize_unicode
    t=request.json['text'][:30000]; return jsonify(indicators=unicode_findings(t),decoded=recover_unicode(t),clean=sanitize_unicode(t))
if __name__=='__main__': app.run(host='127.0.0.1',port=8765,debug=False)
