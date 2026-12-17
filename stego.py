"""Exploratory bit-plane statistics; not a calibrated detector."""
import numpy as np

def analyze_planes(rgb):
    a=np.asarray(rgb.convert('RGB'))
    # Bound work and retain spatial adjacency in a central crop.
    h,w=a.shape[:2]; y=max(0,(h-1024)//2); x=max(0,(w-1024)//2)
    a=a[y:y+1024,x:x+1024]
    rows=[]
    for i,c in enumerate('RGB'):
        for bit in (0,1):
            b=(a[:,:,i]>>bit)&1
            p=float(b.mean()); n=b.size
            pairs=(b[:,1:]!=b[:,:-1]); vertical=(b[1:,:]!=b[:-1,:])
            count=pairs.size+vertical.size
            transitions=float((pairs.sum()+vertical.sum())/count) if count else 0
            entropy=float(-sum(q*np.log2(q) for q in (p,1-p) if q>0))
            candidate=n>=4096 and abs(p-.5)<.025 and abs(transitions-.5)<.025
            rows.append(dict(channel=c,bit=bit,ones_fraction=round(p,4),transition_fraction=round(transitions,4),entropy=round(entropy,4),samples=n,random_like=bool(candidate),region=[x,y,x+a.shape[1],y+a.shape[0]]))
    return rows
