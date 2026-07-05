"""KreditaAI SaaS — Security Middleware: MFA, rate limiting, brute force, input sanitisation, headers."""
import os,re,sys,hmac,time,base64,hashlib,logging,struct,threading,uuid
from functools import wraps
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.parent))
logger=logging.getLogger('kreditaai.security')

_lock=threading.Lock(); _rate={}; _lockout={}
MAX_FAIL=int(os.getenv('MAX_LOGIN_ATTEMPTS',5)); LOCKOUT_MIN=int(os.getenv('LOCKOUT_MINUTES',15))

# ── TOTP RFC 6238 (no pyotp needed) ──────────────────────────────
def _hotp(kb,c):
    h=hmac.new(kb,struct.pack('>Q',c),hashlib.sha1).digest()
    o=h[-1]&0x0F; return(struct.unpack('>I',h[o:o+4])[0]&0x7FFFFFFF)%1_000_000

def generate_totp_secret():
    raw=os.urandom(20); A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    bits=int.from_bytes(raw,'big'); r=[]
    for _ in range(32): r.append(A[bits&0x1F]); bits>>=5
    return ''.join(reversed(r))

def verify_totp(secret,code,window=1):
    try:
        p=secret.upper(); p+='='*((8-len(p)%8)%8)
        kb=base64.b32decode(p); ctr=int(time.time())//30
        return any(_hotp(kb,ctr+s)==int(code) for s in range(-window,window+1))
    except: return False

def get_totp_uri(secret,email,issuer='KreditaAI'):
    return f"otpauth://totp/{issuer}:{email}?secret={secret}&issuer={issuer}&digits=6&period=30"

# ── Rate limiter ──────────────────────────────────────────────────
class RateLimiter:
    def __init__(self,max_calls,window_secs):
        self.m=max_calls; self.w=window_secs
    def is_allowed(self,key):
        with _lock:
            now=time.time(); d=_rate.get(key,{'c':0,'s':now})
            if now-d['s']>=self.w: d={'c':0,'s':now}
            d['c']+=1; _rate[key]=d
            return d['c']<=self.m,{'limit':self.m,'remaining':max(0,self.m-d['c']),'reset_at':int(d['s']+self.w)}

_limiters={'login':RateLimiter(5,300),'api_default':RateLimiter(100,60),
           'scoring':RateLimiter(1000,86400),'upload':RateLimiter(20,3600),'pw':RateLimiter(3,3600)}

def check_rate_limit(key,name='api_default'):
    return _limiters.get(name,_limiters['api_default']).is_allowed(key)

# ── Brute force ───────────────────────────────────────────────────
def record_login_failure(email):
    with _lock:
        now=time.time(); d=_lockout.get(email,{'f':0,'u':0.0})
        if d['u'] and now>d['u']: d={'f':0,'u':0.0}
        d['f']+=1
        if d['f']>=MAX_FAIL: d['u']=now+LOCKOUT_MIN*60; logger.warning(f"Locked: {email}")
        _lockout[email]=d; return d

def is_account_locked(email):
    with _lock:
        now=time.time(); d=_lockout.get(email,{'f':0,'u':0.0})
        return (True,d['u']-now) if d['u'] and now<d['u'] else (False,0.0)

def clear_login_failures(email):
    with _lock: _lockout.pop(email,None)

# ── Input sanitisation ────────────────────────────────────────────
_SQL=re.compile(r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|EXEC|UNION)\b.*[\=\'\"\;])|['\"];?\s*--|\/\*.*?\*\/",re.I|re.S)
_XSS=re.compile(r"<script[^>]*>.*?</script>|javascript\s*:|on\w+\s*=|<iframe|eval\s*\(",re.I|re.S)

def sanitise(v,max_len=500):
    if not isinstance(v,str): return str(v)[:max_len]
    return re.sub(r'<[^>]+>','',v).replace('\x00','').strip()[:max_len]

def sanitise_dict(d,schema=None):
    out={}
    for k,v in d.items():
        if isinstance(v,str): out[k]=sanitise(v,(schema or {}).get(k,500))
        elif isinstance(v,dict): out[k]=sanitise_dict(v,schema)
        elif isinstance(v,list): out[k]=[sanitise(i) if isinstance(i,str) else i for i in v]
        else: out[k]=v
    return out

def validate_phone_ke(p):
    p=re.sub(r'[\s\-\(\)]','',p or '')
    if re.match(r'^0[71]\d{8}$',p): return '+254'+p[1:]
    if re.match(r'^\+2547\d{8}$',p): return p
    if re.match(r'^2547\d{8}$',p): return '+'+p
    return None

def validate_national_id_ke(n): return bool(re.match(r'^\d{7,8}$',str(n or '').strip()))
def validate_email(e): return bool(re.match(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$',e or ''))

def validate_password(pw):
    if len(pw)<10: return False,"Min 10 characters"
    if not re.search(r'[A-Z]',pw): return False,"Needs uppercase"
    if not re.search(r'[a-z]',pw): return False,"Needs lowercase"
    if not re.search(r'\d',pw): return False,"Needs number"
    if not re.search(r'[!@#$%^&*(),.?\":{}|<>]',pw): return False,"Needs special char"
    if any(c in pw.lower() for c in ['password','kreditaai','12345678']): return False,"Too common"
    return True,""

# ── Security headers ──────────────────────────────────────────────
HEADERS={
    'Strict-Transport-Security':'max-age=31536000; includeSubDomains; preload',
    'X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff',
    'X-XSS-Protection':'1; mode=block','Referrer-Policy':'strict-origin-when-cross-origin',
    'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy':(
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://fonts.gstatic.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; "
        "connect-src 'self' https://api.anthropic.com; frame-ancestors 'none';"
    ),
}

def apply_security_headers(resp):
    for k,v in HEADERS.items(): resp.headers[k]=v
    resp.headers.pop('Server',None); resp.headers.pop('X-Powered-By',None)
    return resp

# ── File upload security ──────────────────────────────────────────
ALLOWED_EXT={'.pdf','.csv','.xls','.xlsx','.txt'}
ALLOWED_MIME={'application/pdf','text/csv','application/vnd.ms-excel',
              'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','text/plain'}
MAX_BYTES=int(os.getenv('MAX_UPLOAD_MB',16))*1024*1024

def validate_upload(filename,content_type,size_bytes):
    if size_bytes>MAX_BYTES: return False,f"File too large (max {MAX_BYTES//(1024*1024)}MB)"
    ext=Path(filename).suffix.lower()
    if ext not in ALLOWED_EXT: return False,f"Extension '{ext}' not allowed"
    if content_type and content_type.split(';')[0].strip() not in ALLOWED_MIME: return False,"MIME type not allowed"
    if any(c in filename for c in ['..','/','\\']):  return False,"Invalid filename"
    return True,""

def safe_filename(fn):
    ext=Path(fn).suffix.lower(); name=re.sub(r'[^\w\-]','_',Path(fn).stem)[:50]
    return f"{uuid.uuid4().hex}_{name}{ext}"

# ── Decorator ─────────────────────────────────────────────────────
def rate_limit(name='api_default',key_fn=None):
    def dec(f):
        @wraps(f)
        def wrap(*a,**kw):
            try:
                from flask import request,jsonify,g
                key=key_fn(request) if key_fn else (getattr(g,'lender_id',None) or request.remote_addr)
                ok,info=check_rate_limit(str(key),name)
                if not ok: return jsonify({'error':'Rate limit exceeded','retry_after':info['reset_at']-int(time.time())}),429
            except Exception as e: logger.warning(f"Rate limit err: {e}")
            return f(*a,**kw)
        return wrap
    return dec
