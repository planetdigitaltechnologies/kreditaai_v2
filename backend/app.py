"""
KreditaAI SaaS v3 — Production Flask API
All original endpoints + Security, Billing, Compliance, KYB, MFA, Workers.
"""
import os, sys, json, uuid, hashlib, hmac, logging, threading, time
from datetime import datetime, timedelta, date
from functools import wraps
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from database.db import get_db, init_db, seed_demo_data, row_to_dict, rows_to_list
from backend.scoring_engine import ScoringEngine, SMSParser
from middleware.security import (apply_security_headers, check_rate_limit,
    record_login_failure, is_account_locked, clear_login_failures,
    sanitise_dict, validate_phone_ke, validate_email, validate_password,
    generate_totp_secret, verify_totp, get_totp_uri, safe_filename, validate_upload)
from billing.billing import usage_meter, invoice_engine, mpesa_stk, kyb_engine, PLANS
from compliance.dpa import consent_manager, erasure_engine, crb_reporter, bias_auditor, dpia_tracker

logger = logging.getLogger('kreditaai.api')

try:
    from flask import Flask, request, jsonify, g
    app = Flask(__name__)
    app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_UPLOAD_MB',16)) * 1024 * 1024
except ImportError:
    raise RuntimeError("Flask not installed. Run: pip install flask")

SECRET_KEY = os.environ.get('SECRET_KEY', 'kreditaai-dev-secret-change-in-production')

# ── Token helpers ─────────────────────────────────────────────────
def hash_password(pw):
    salt = SECRET_KEY[:16]
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000).hex()

def hash_api_key(key):
    return hashlib.sha256(key.encode()).hexdigest()

def create_token(payload, hours=8):
    import base64
    payload['exp'] = (datetime.utcnow()+timedelta(hours=hours)).isoformat()
    payload['iat'] = datetime.utcnow().isoformat()
    b64 = base64.urlsafe_b64encode(json.dumps(payload,default=str).encode()).decode()
    sig = hmac.new(SECRET_KEY.encode(), b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"

def verify_token(token):
    import base64
    try:
        b64, sig = token.split('.')
        if not hmac.compare_digest(sig, hmac.new(SECRET_KEY.encode(), b64.encode(), hashlib.sha256).hexdigest()):
            return None
        data = json.loads(base64.urlsafe_b64decode(b64+'==').decode())
        if datetime.fromisoformat(data['exp']) < datetime.utcnow(): return None
        return data
    except: return None

# ── CORS ──────────────────────────────────────────────────────────
@app.after_request
def after_request(response):
    response.headers['Access-Control-Allow-Origin']  = os.getenv('CORS_ORIGIN','*')
    response.headers['Access-Control-Allow-Methods'] = 'GET,POST,PUT,DELETE,OPTIONS,PATCH'
    response.headers['Access-Control-Allow-Headers'] = 'Content-Type,Authorization,X-API-Key'
    apply_security_headers(response)
    return response

@app.route('/', defaults={'path':''}, methods=['OPTIONS'])
@app.route('/<path:path>', methods=['OPTIONS'])
def options(path): return jsonify({}), 200

# ── Auth decorators ───────────────────────────────────────────────
def require_auth(f):
    @wraps(f)
    def dec(*a,**kw):
        auth = request.headers.get('Authorization','')
        if not auth.startswith('Bearer '): return jsonify({'error':'Missing Authorization header'}),401
        payload = verify_token(auth[7:])
        if not payload: return jsonify({'error':'Token invalid or expired'}),401
        g.user = payload; g.lender_id = payload.get('lender_id')
        # Usage metering
        try: usage_meter.record_api_call(g.lender_id)
        except: pass
        return f(*a,**kw)
    return dec

def require_api_key(f):
    @wraps(f)
    def dec(*a,**kw):
        key = request.headers.get('X-API-Key') or request.headers.get('Authorization','').replace('Bearer ','')
        if not key: return jsonify({'error':'Missing X-API-Key header'}),401
        with get_db() as db:
            row = db.execute("SELECT ak.*,l.is_active as la FROM api_keys ak JOIN lenders l ON l.id=ak.lender_id WHERE ak.key_hash=? AND ak.is_active=1",
                (hash_api_key(key),)).fetchone()
        if not row: return jsonify({'error':'Invalid API key'}),401
        row = dict(row)
        if not row.get('la'): return jsonify({'error':'Lender account suspended'}),403
        g.lender_id = row['lender_id']; g.api_key_id = row['id']
        with get_db() as db:
            db.execute("UPDATE api_keys SET last_used=CURRENT_TIMESTAMP WHERE id=?",(row['id'],))
        try: usage_meter.record_api_call(g.lender_id)
        except: pass
        return f(*a,**kw)
    return dec

def _audit(action, status=200):
    try:
        uid = getattr(g,'user',{}).get('user_id') if hasattr(g,'user') else None
        lid = getattr(g,'lender_id',None)
        with get_db() as db:
            db.execute("INSERT INTO audit_log(id,user_id,lender_id,action,request_method,request_path,status_code,request_ip) VALUES(?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()),uid,lid,action,request.method,request.path,status,request.remote_addr))
    except: pass

def paginate(items, page=1, per_page=20):
    start=(page-1)*per_page; end=start+per_page
    return {'data':items[start:end],'pagination':{'page':page,'per_page':per_page,
            'total':len(items),'pages':max(1,-(-len(items)//per_page))}}

# ════════════════════════════════════════════════════════════════
# AUTH
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/auth/login', methods=['POST'])
def login():
    data = sanitise_dict(request.get_json() or {})
    email = data.get('email','').lower().strip()
    password = data.get('password','')
    if not email or not password: return jsonify({'error':'Email and password required'}),400

    # Rate limit logins
    ok, info = check_rate_limit(f"login:{request.remote_addr}", 'login')
    if not ok: return jsonify({'error':'Too many login attempts. Try again later.','retry_after':info['reset_at']}),429

    # Brute force check
    locked, secs = is_account_locked(email)
    if locked: return jsonify({'error':f'Account locked. Try again in {int(secs//60)+1} minutes.'}),429

    pw_hash = hash_password(password)
    with get_db() as db:
        row = db.execute("""SELECT u.*,l.name as lender_name,l.id as lender_id,l.is_active as la,l.is_verified as lv
            FROM lender_users u JOIN lenders l ON l.id=u.lender_id
            WHERE u.email=? AND u.password_hash=? AND u.is_active=1""",(email,pw_hash)).fetchone()

    if not row:
        record_login_failure(email)
        return jsonify({'error':'Invalid credentials'}),401

    row = dict(row)
    if not row.get('la'): return jsonify({'error':'Account suspended'}),403
    clear_login_failures(email)

    # MFA check
    if row.get('mfa_enabled'):
        mfa_code = data.get('mfa_code','')
        if not mfa_code:
            return jsonify({'error':'MFA code required','mfa_required':True}),403
        if not verify_totp(row['mfa_secret'], mfa_code):
            record_login_failure(email)
            return jsonify({'error':'Invalid MFA code'}),401

    with get_db() as db:
        db.execute("UPDATE lender_users SET last_login=CURRENT_TIMESTAMP WHERE id=?",(row['id'],))

    token = create_token({'user_id':row['id'],'lender_id':row['lender_id'],
        'email':row['email'],'role':row['role'],'lender_name':row['lender_name']})

    _audit('login')
    return jsonify({'token':token,'user':{'id':row['id'],'name':row['full_name'],
        'email':row['email'],'role':row['role'],'lender_id':row['lender_id'],
        'lender_name':row['lender_name'],'mfa_enabled':bool(row.get('mfa_enabled'))},'expires_in':28800})

@app.route('/api/v3/auth/me', methods=['GET'])
@require_auth
def get_me():
    with get_db() as db:
        u = db.execute("SELECT u.*,l.name as lender_name FROM lender_users u JOIN lenders l ON l.id=u.lender_id WHERE u.id=?",(g.user['user_id'],)).fetchone()
    return jsonify(row_to_dict(u))

@app.route('/api/v3/auth/change-password', methods=['POST'])
@require_auth
def change_password():
    data = request.get_json() or {}
    new_pw = data.get('new_password','')
    ok, msg = validate_password(new_pw)
    if not ok: return jsonify({'error':msg}),400
    with get_db() as db:
        db.execute("UPDATE lender_users SET password_hash=? WHERE id=?",(hash_password(new_pw),g.user['user_id']))
    _audit('change_password')
    return jsonify({'success':True,'message':'Password updated'})

@app.route('/api/v3/auth/mfa/setup', methods=['POST'])
@require_auth
def mfa_setup():
    secret = generate_totp_secret()
    uri = get_totp_uri(secret, g.user['email'])
    with get_db() as db:
        db.execute("UPDATE lender_users SET mfa_secret=? WHERE id=?",(secret,g.user['user_id']))
    return jsonify({'secret':secret,'otpauth_uri':uri,
        'message':'Scan QR code with Google Authenticator or Authy, then call /auth/mfa/verify to activate'})

@app.route('/api/v3/auth/mfa/verify', methods=['POST'])
@require_auth
def mfa_verify():
    data = request.get_json() or {}
    code = str(data.get('code',''))
    with get_db() as db:
        user = dict(db.execute("SELECT mfa_secret FROM lender_users WHERE id=?",(g.user['user_id'],)).fetchone())
    if not user.get('mfa_secret'): return jsonify({'error':'Run /auth/mfa/setup first'}),400
    if not verify_totp(user['mfa_secret'], code): return jsonify({'error':'Invalid code'}),400
    with get_db() as db:
        db.execute("UPDATE lender_users SET mfa_enabled=1 WHERE id=?",(g.user['user_id'],))
    return jsonify({'success':True,'message':'MFA enabled successfully'})

@app.route('/api/v3/auth/mfa/disable', methods=['POST'])
@require_auth
def mfa_disable():
    if g.user.get('role') not in ('admin',): return jsonify({'error':'Admin only'}),403
    with get_db() as db:
        db.execute("UPDATE lender_users SET mfa_enabled=0,mfa_secret=NULL WHERE id=?",(g.user['user_id'],))
    return jsonify({'success':True,'message':'MFA disabled'})

# ════════════════════════════════════════════════════════════════
# HEALTH & VERSION
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/health', methods=['GET'])
def health():
    try:
        with get_db() as db: db.execute("SELECT 1")
        db_ok = True
    except: db_ok = False
    return jsonify({'status':'healthy' if db_ok else 'degraded','version':'3.0.0',
        'db':'ok' if db_ok else 'error','timestamp':datetime.utcnow().isoformat()+'Z',
        'env':os.getenv('ENV','development')}), 200 if db_ok else 503

@app.route('/api/v3/version', methods=['GET'])
def version():
    return jsonify({'name':'KreditaAI SaaS','version':'3.0.0',
        'features':['ai_scoring','mfa_totp','rate_limiting','billing','kyb_onboarding',
                    'consent_management','right_to_erasure','crb_reporting','bias_audit',
                    'dpia_tracking','async_workers','webhooks','api_keys','audit_log'],
        'compliance':['Kenya DPA 2019','CBK DCP Regulations 2022','CBK RBCPM 2025','CBK AI Guidelines']})

# ════════════════════════════════════════════════════════════════
# DASHBOARD
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/dashboard', methods=['GET'])
@require_auth
def dashboard():
    lid = g.lender_id
    with get_db() as db:
        total  = db.execute("SELECT COUNT(*) FROM customers WHERE lender_id=?",(lid,)).fetchone()[0]
        s30    = db.execute("SELECT COUNT(DISTINCT customer_id) FROM credit_scores WHERE lender_id=? AND created_at>datetime('now','-30 days')",(lid,)).fetchone()[0]
        avg_sc = db.execute("SELECT AVG(score) FROM credit_scores WHERE lender_id=?",(lid,)).fetchone()[0]
        loans  = db.execute("SELECT COUNT(*),SUM(amount_ksh) FROM loan_applications WHERE lender_id=? AND status='disbursed'",(lid,)).fetchone()
        recent = db.execute("""SELECT cs.id,cs.score,cs.grade,cs.label,cs.created_at,cs.max_loan_ksh,
            c.full_name,c.phone,c.county FROM credit_scores cs JOIN customers c ON c.id=cs.customer_id
            WHERE cs.lender_id=? ORDER BY cs.created_at DESC LIMIT 10""",(lid,)).fetchall()
        snap   = db.execute("SELECT * FROM portfolio_snapshots WHERE lender_id=? ORDER BY snapshot_date DESC LIMIT 1",(lid,)).fetchone()
        srcs   = db.execute("SELECT * FROM data_source_connections WHERE lender_id=?",(lid,)).fetchall()
    usage = usage_meter.get_summary(lid)
    dpia  = dpia_tracker.status()
    return jsonify({'kpis':{'total_customers':total,'scored_last_30d':s30,'avg_score':round(avg_sc or 0,1),
        'total_loans_disbursed':loans[0] or 0,'total_amount_ksh':loans[1] or 0},
        'recent_scores':rows_to_list(recent),'portfolio':row_to_dict(snap),
        'data_sources':rows_to_list(srcs),'usage':usage,
        'dpia':{'completed':dpia['completed'],'total':dpia['total_required'],'launch_ready':dpia['launch_ready']}})

# ════════════════════════════════════════════════════════════════
# CUSTOMERS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/customers', methods=['GET'])
@require_auth
def list_customers():
    lid = g.lender_id
    page = int(request.args.get('page',1)); per_page = int(request.args.get('per_page',20))
    search = sanitise_dict({'q':request.args.get('search','')})['q']
    with get_db() as db:
        q = """SELECT c.*,cs.score,cs.grade,cs.label,cs.max_loan_ksh,cs.risk_flags,cs.created_at as scored_at
            FROM customers c LEFT JOIN credit_scores cs ON cs.id=(
                SELECT id FROM credit_scores WHERE customer_id=c.id ORDER BY created_at DESC LIMIT 1)
            WHERE c.lender_id=? AND c.data_deletion_requested=0"""
        params = [lid]
        if search:
            q += " AND (c.full_name LIKE ? OR c.phone LIKE ? OR c.national_id LIKE ?)"
            params += [f'%{search}%',f'%{search}%',f'%{search}%']
        q += " ORDER BY c.created_at DESC"
        rows = db.execute(q,params).fetchall()
    result = rows_to_list(rows)
    for r in result:
        try: r['risk_flags']=json.loads(r.get('risk_flags') or '[]')
        except: r['risk_flags']=[]
    return jsonify(paginate(result,page,per_page))

@app.route('/api/v3/customers', methods=['POST'])
@require_auth
def create_customer():
    data = sanitise_dict(request.get_json() or {}, {'full_name':200,'phone':20,'national_id':20,'county':100})
    if not data.get('full_name') or not data.get('phone'): return jsonify({'error':'full_name and phone required'}),400
    phone = validate_phone_ke(data['phone']) or data['phone']
    lid = g.lender_id
    with get_db() as db:
        ex = db.execute("SELECT id FROM customers WHERE phone=? AND lender_id=?",(phone,lid)).fetchone()
        if ex:
            cid = ex['id']
            db.execute("UPDATE customers SET full_name=COALESCE(?,full_name),national_id=COALESCE(?,national_id),county=COALESCE(?,county),employment_status=COALESCE(?,employment_status),monthly_income_ksh=COALESCE(?,monthly_income_ksh),gender=COALESCE(?,gender),updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (data.get('full_name'),data.get('national_id'),data.get('county'),data.get('employment_status'),data.get('monthly_income_ksh'),data.get('gender'),cid))
            return jsonify({'id':cid,'created':False}),200
        cid = str(uuid.uuid4())
        db.execute("""INSERT INTO customers(id,lender_id,full_name,phone,national_id,county,employment_status,
            monthly_income_ksh,gender,consent_given,consent_timestamp,external_id)
            VALUES(?,?,?,?,?,?,?,?,?,1,CURRENT_TIMESTAMP,?)""",
            (cid,lid,data['full_name'],phone,data.get('national_id'),data.get('county'),
             data.get('employment_status'),data.get('monthly_income_ksh'),data.get('gender'),data.get('external_id')))
    _audit('create_customer',201)
    return jsonify({'id':cid,'created':True}),201

@app.route('/api/v3/customers/<cid>', methods=['GET'])
@require_auth
def get_customer(cid):
    with get_db() as db:
        c = db.execute("SELECT * FROM customers WHERE id=? AND lender_id=?",(cid,g.lender_id)).fetchone()
        if not c: return jsonify({'error':'Not found'}),404
        scores  = db.execute("SELECT * FROM credit_scores WHERE customer_id=? ORDER BY created_at DESC LIMIT 5",(cid,)).fetchall()
        loans   = db.execute("SELECT * FROM loan_applications WHERE customer_id=? ORDER BY created_at DESC",(cid,)).fetchall()
        txn_sum = db.execute("SELECT txn_type,COUNT(*) n,SUM(amount_ksh) total FROM transactions WHERE customer_id=? GROUP BY txn_type",(cid,)).fetchall()
        sms_n   = db.execute("SELECT COUNT(*) FROM sms_messages WHERE customer_id=?",(cid,)).fetchone()[0]
        consent = db.execute("SELECT * FROM consent_records WHERE customer_id=? AND lender_id=? AND is_active=1 ORDER BY consented_at DESC LIMIT 1",(cid,g.lender_id)).fetchone()
    sl = rows_to_list(scores)
    for s in sl:
        try: s['risk_flags']=json.loads(s.get('risk_flags') or '[]')
        except: s['risk_flags']=[]
    return jsonify({'customer':row_to_dict(c),'latest_score':sl[0] if sl else None,
        'score_history':sl,'loans':rows_to_list(loans),'transaction_summary':rows_to_list(txn_sum),
        'sms_count':sms_n,'consent':row_to_dict(consent)})

@app.route('/api/v3/customers/<cid>', methods=['PUT'])
@require_auth
def update_customer(cid):
    data = sanitise_dict(request.get_json() or {})
    with get_db() as db:
        db.execute("UPDATE customers SET full_name=COALESCE(?,full_name),national_id=COALESCE(?,national_id),county=COALESCE(?,county),employment_status=COALESCE(?,employment_status),monthly_income_ksh=COALESCE(?,monthly_income_ksh),gender=COALESCE(?,gender),updated_at=CURRENT_TIMESTAMP WHERE id=? AND lender_id=?",
            (data.get('full_name'),data.get('national_id'),data.get('county'),data.get('employment_status'),data.get('monthly_income_ksh'),data.get('gender'),cid,g.lender_id))
    return jsonify({'success':True})

# ════════════════════════════════════════════════════════════════
# SCORING
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/score', methods=['POST'])
@require_auth
def score_customer():
    data = sanitise_dict(request.get_json() or {})
    lid  = g.lender_id

    # Billing check
    allowed, usage_info = usage_meter.record_score(lid)
    if not allowed: return jsonify({'error':usage_info.get('error'),'usage':usage_info}),402

    phone   = validate_phone_ke(data.get('phone','')) or data.get('phone','')
    purpose = data.get('loan_purpose','personal')
    amount  = int(data.get('requested_amount',0))
    cust_id = data.get('customer_id')

    with get_db() as db:
        if cust_id:
            c = db.execute("SELECT id FROM customers WHERE id=? AND lender_id=?",(cust_id,lid)).fetchone()
        elif phone:
            c = db.execute("SELECT id FROM customers WHERE phone=? AND lender_id=?",(phone,lid)).fetchone()
            if c: cust_id = c['id']
        else:
            return jsonify({'error':'customer_id or phone required'}),400

        if not c and data.get('full_name') and phone:
            cust_id = str(uuid.uuid4())
            db.execute("INSERT INTO customers(id,lender_id,full_name,phone,national_id,county,employment_status,monthly_income_ksh,gender,consent_given,consent_timestamp) VALUES(?,?,?,?,?,?,?,?,?,1,CURRENT_TIMESTAMP)",
                (cust_id,lid,data['full_name'],phone,data.get('national_id'),data.get('county'),data.get('employment_status'),data.get('monthly_income_ksh'),data.get('gender')))
        elif not c:
            return jsonify({'error':'Customer not found. Provide full_name to auto-create.'}),404
        elif not cust_id:
            cust_id = c['id']

    try:
        with get_db() as db:
            engine = ScoringEngine(db)
            result = engine.score_customer(cust_id, lid, purpose, amount)

        score_id = str(uuid.uuid4())
        with get_db() as db:
            db.execute("""INSERT INTO credit_scores(id,customer_id,lender_id,score,grade,label,percentile,
                factor_cashflow,factor_repayment,factor_income_stability,factor_debt_ratio,factor_network,
                factor_data_completeness,factor_utility_payments,factor_sacco_history,
                max_loan_ksh,recommended_loan_ksh,recommended_rate_min,recommended_rate_max,
                recommended_tenor_min,recommended_tenor_max,best_repayment_day,safe_monthly_repay_ksh,
                risk_flags,over_indebted,active_loan_count,food_insecurity_risk,
                ai_insight,ai_strategy,ai_warning,sources_used,data_freshness_days,confidence_pct,latency_ms,expires_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now','+30 days'))""",
                (score_id,cust_id,lid,result['score'],result['grade'],result['label'],result['percentile'],
                 result['factors']['cashflow_consistency'],result['factors']['repayment_history'],
                 result['factors']['income_stability'],result['factors']['debt_ratio'],
                 result['factors']['network_signals'],result['factors']['data_completeness'],
                 result['factors']['utility_payments'],result['factors']['sacco_history'],
                 result['max_loan_ksh'],result['recommended_loan_ksh'],result['recommended_rate_min'],
                 result['recommended_rate_max'],result['recommended_tenor_min'],result['recommended_tenor_max'],
                 result['best_repayment_day'],result['safe_monthly_repay_ksh'],
                 json.dumps(result['risk_flags']),result['over_indebted'],result['active_loan_count'],
                 result['food_insecurity_risk'],result['ai_insight'],result['ai_strategy'],result.get('ai_warning'),
                 json.dumps(result['sources_used']),result['data_freshness_days'],result['confidence_pct'],result['latency_ms']))

        # Onboarding progress
        try:
            with get_db() as db:
                db.execute("INSERT OR IGNORE INTO onboarding_progress(lender_id) VALUES(?)",(lid,))
                db.execute("UPDATE onboarding_progress SET first_score_run=1,updated_at=CURRENT_TIMESTAMP WHERE lender_id=?",(lid,))
        except: pass

        result['score_id'] = score_id
        result['usage']    = usage_info
        _audit('score_customer')
        return jsonify(result)
    except Exception as e:
        logger.error(f"Scoring error: {e}", exc_info=True)
        return jsonify({'error':f'Scoring failed: {str(e)}'}),500

@app.route('/api/v3/score/<score_id>', methods=['GET'])
@require_auth
def get_score(score_id):
    with get_db() as db:
        row = db.execute("SELECT cs.*,c.full_name,c.phone FROM credit_scores cs JOIN customers c ON c.id=cs.customer_id WHERE cs.id=? AND cs.lender_id=?",(score_id,g.lender_id)).fetchone()
    if not row: return jsonify({'error':'Not found'}),404
    r = row_to_dict(row)
    try: r['risk_flags']=json.loads(r.get('risk_flags') or '[]')
    except: r['risk_flags']=[]
    try: r['sources_used']=json.loads(r.get('sources_used') or '[]')
    except: r['sources_used']=[]
    return jsonify(r)

@app.route('/api/v3/score/bulk', methods=['POST'])
@require_auth
def score_bulk():
    data = request.get_json() or {}
    custs = data.get('customers',[])
    if not custs: return jsonify({'error':'customers array required'}),400
    if len(custs)>500: return jsonify({'error':'Max 500 per batch'}),400
    from workers.jobs import queue
    job_id = queue.enqueue('bulk_score', g.lender_id, {'customer_ids':[c['customer_id'] for c in custs if 'customer_id' in c],'purpose':data.get('purpose','personal')})
    return jsonify({'job_id':job_id,'status':'processing','count':len(custs),'message':'Poll /api/v3/jobs/'+job_id}),202

# ════════════════════════════════════════════════════════════════
# SMS & TRANSACTIONS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/customers/<cid>/sms', methods=['POST'])
@require_auth
def ingest_sms(cid):
    data   = request.get_json() or {}
    msgs   = data if isinstance(data,list) else data.get('messages',[])
    parser = SMSParser(); parsed = 0
    with get_db() as db:
        for m in msgs:
            sender=m.get('sender',''); body=m.get('body',''); ts=m.get('timestamp',datetime.utcnow().isoformat())
            p = parser.parse(sender,body)
            db.execute("INSERT INTO sms_messages(id,customer_id,lender_id,sender,body,sms_type,amount_ksh,balance_ksh,counterparty,sms_timestamp,parsed,parse_confidence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()),cid,g.lender_id,p['sender'],p['body'],p['sms_type'],p.get('amount_ksh'),p.get('balance_ksh'),p.get('counterparty'),ts,1 if p['parse_confidence']>0 else 0,p['parse_confidence']))
            if p['parse_confidence']>0.5 and p.get('amount_ksh'):
                ttype='credit' if 'credit' in p['sms_type'] else 'utility' if 'paybill' in p['sms_type'] else 'debit'
                src='mpesa' if 'mpesa' in p['sms_type'] else 'airtel' if 'airtel' in p['sms_type'] else 'sms_parsed'
                db.execute("INSERT INTO transactions(id,customer_id,lender_id,source,txn_type,amount_ksh,balance_ksh,description,counterparty,txn_date,month_year) VALUES(?,?,?,?,?,?,?,?,?,date(?),substr(?,1,7))",
                    (str(uuid.uuid4()),cid,g.lender_id,src,ttype,p['amount_ksh'],p.get('balance_ksh'),body[:200],p.get('counterparty'),ts,ts))
                parsed+=1
    return jsonify({'received':len(msgs),'parsed':parsed,'parse_rate':f'{(parsed/max(1,len(msgs))*100):.0f}%'})

@app.route('/api/v3/customers/<cid>/sms', methods=['GET'])
@require_auth
def list_sms(cid):
    page=int(request.args.get('page',1))
    with get_db() as db:
        rows=db.execute("SELECT * FROM sms_messages WHERE customer_id=? AND lender_id=? ORDER BY sms_timestamp DESC",(cid,g.lender_id)).fetchall()
    return jsonify(paginate(rows_to_list(rows),page,30))

@app.route('/api/v3/customers/<cid>/transactions', methods=['GET'])
@require_auth
def list_transactions(cid):
    page=int(request.args.get('page',1)); src=request.args.get('source'); tt=request.args.get('type')
    with get_db() as db:
        q="SELECT * FROM transactions WHERE customer_id=? AND lender_id=?"; params=[cid,g.lender_id]
        if src: q+=" AND source=?"; params.append(src)
        if tt: q+=" AND txn_type=?"; params.append(tt)
        q+=" ORDER BY txn_date DESC"
        rows=db.execute(q,params).fetchall()
    return jsonify(paginate(rows_to_list(rows),page,50))

@app.route('/api/v3/customers/<cid>/transactions', methods=['POST'])
@require_auth
def add_transactions(cid):
    data=request.get_json() or {}; txns=data if isinstance(data,list) else data.get('transactions',[]); n=0
    with get_db() as db:
        for t in txns:
            try:
                db.execute("INSERT INTO transactions(id,customer_id,lender_id,source,txn_type,amount_ksh,balance_ksh,description,reference,counterparty,txn_date,month_year) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (str(uuid.uuid4()),cid,g.lender_id,t.get('source','manual'),t.get('txn_type','credit'),
                     t.get('amount_ksh',0),t.get('balance_ksh'),t.get('description'),t.get('reference'),t.get('counterparty'),t.get('txn_date'),str(t.get('txn_date',''))[:7]))
                n+=1
            except: pass
    return jsonify({'inserted':n,'total':len(txns)})

# ════════════════════════════════════════════════════════════════
# DOCUMENTS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/customers/<cid>/documents', methods=['POST'])
@require_auth
def upload_document(cid):
    if 'file' not in request.files: return jsonify({'error':'No file uploaded'}),400
    f=request.files['file']; doc_type=request.form.get('doc_type','bank_statement')
    ok,err=validate_upload(f.filename,f.content_type,0)
    if not ok: return jsonify({'error':err}),400
    upload_dir=os.path.join(str(Path(__file__).parent.parent/'uploads'),g.lender_id)
    os.makedirs(upload_dir,exist_ok=True)
    doc_id=str(uuid.uuid4()); fname=safe_filename(f.filename); fpath=os.path.join(upload_dir,fname)
    f.save(fpath); sz=os.path.getsize(fpath)//1024
    with get_db() as db:
        db.execute("INSERT INTO documents(id,customer_id,lender_id,doc_type,filename,file_path,file_size_kb,mime_type,parse_status,uploaded_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (doc_id,cid,g.lender_id,doc_type,f.filename,fpath,sz,f.content_type,'pending',g.user.get('user_id')))
    return jsonify({'doc_id':doc_id,'filename':f.filename,'status':'pending','message':'Parsing in background — re-score after processing'}),201

@app.route('/api/v3/customers/<cid>/documents', methods=['GET'])
@require_auth
def list_documents(cid):
    with get_db() as db:
        rows=db.execute("SELECT id,doc_type,filename,file_size_kb,parse_status,txn_count,created_at FROM documents WHERE customer_id=? AND lender_id=? ORDER BY created_at DESC",(cid,g.lender_id)).fetchall()
    return jsonify(rows_to_list(rows))

# ════════════════════════════════════════════════════════════════
# LOANS & REPAYMENTS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/loans', methods=['GET'])
@require_auth
def list_loans():
    page=int(request.args.get('page',1)); status=request.args.get('status')
    with get_db() as db:
        q="SELECT la.*,c.full_name,c.phone,cs.score FROM loan_applications la JOIN customers c ON c.id=la.customer_id LEFT JOIN credit_scores cs ON cs.id=la.score_id WHERE la.lender_id=?"
        params=[g.lender_id]
        if status: q+=" AND la.status=?"; params.append(status)
        q+=" ORDER BY la.created_at DESC"
        rows=db.execute(q,params).fetchall()
    return jsonify(paginate(rows_to_list(rows),page,20))

@app.route('/api/v3/loans', methods=['POST'])
@require_auth
def create_loan():
    data=sanitise_dict(request.get_json() or {})
    for f in ['customer_id','amount_ksh','tenor_months']:
        if not data.get(f): return jsonify({'error':f'{f} required'}),400
    lid=g.lender_id; loan_id=str(uuid.uuid4())
    with get_db() as db:
        score=db.execute("SELECT id FROM credit_scores WHERE customer_id=? ORDER BY created_at DESC LIMIT 1",(data['customer_id'],)).fetchone()
        db.execute("INSERT INTO loan_applications(id,customer_id,lender_id,score_id,amount_ksh,tenor_months,purpose,interest_rate,status,best_repay_day,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (loan_id,data['customer_id'],lid,score['id'] if score else None,data['amount_ksh'],data['tenor_months'],data.get('purpose','personal'),data.get('interest_rate'),data.get('status','pending'),data.get('best_repay_day',5),data.get('notes')))
    return jsonify({'loan_id':loan_id,'status':'pending'}),201

@app.route('/api/v3/loans/<loan_id>/approve', methods=['POST'])
@require_auth
def approve_loan(loan_id):
    with get_db() as db:
        db.execute("UPDATE loan_applications SET status='disbursed',approved_by=?,approved_at=CURRENT_TIMESTAMP,disbursed_at=CURRENT_TIMESTAMP WHERE id=? AND lender_id=?",
            (g.user.get('user_id'),loan_id,g.lender_id))
    _audit('approve_loan')
    return jsonify({'success':True,'loan_id':loan_id,'status':'disbursed'})

@app.route('/api/v3/loans/<loan_id>/reject', methods=['POST'])
@require_auth
def reject_loan(loan_id):
    data=request.get_json() or {}
    with get_db() as db:
        db.execute("UPDATE loan_applications SET status='rejected',rejection_reason=? WHERE id=? AND lender_id=?",
            (data.get('reason','Score below threshold'),loan_id,g.lender_id))
    return jsonify({'success':True,'loan_id':loan_id,'status':'rejected'})

@app.route('/api/v3/loans/<loan_id>/repayments', methods=['GET'])
@require_auth
def list_repayments(loan_id):
    with get_db() as db:
        rows=db.execute("SELECT * FROM repayments WHERE loan_id=? AND lender_id=? ORDER BY due_date DESC",(loan_id,g.lender_id)).fetchall()
    return jsonify(rows_to_list(rows))

@app.route('/api/v3/loans/<loan_id>/repayments', methods=['POST'])
@require_auth
def record_repayment(loan_id):
    data=request.get_json() or {}
    with get_db() as db:
        loan=db.execute("SELECT * FROM loan_applications WHERE id=?",(loan_id,)).fetchone()
        if not loan: return jsonify({'error':'Loan not found'}),404
        rid=str(uuid.uuid4())
        db.execute("INSERT INTO repayments(id,loan_id,customer_id,lender_id,amount_ksh,principal_ksh,interest_ksh,due_date,paid_date,status,payment_method,mpesa_ref) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid,loan_id,loan['customer_id'],g.lender_id,data.get('amount_ksh',0),data.get('principal_ksh'),data.get('interest_ksh'),data.get('due_date'),data.get('paid_date',date.today().isoformat()),data.get('status','paid'),data.get('payment_method','mpesa'),data.get('mpesa_ref')))
    return jsonify({'repayment_id':rid,'status':'recorded'}),201

# ════════════════════════════════════════════════════════════════
# AI INSIGHTS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/insights/portfolio', methods=['GET'])
@require_auth
def portfolio_insights():
    lid=g.lender_id
    with get_db() as db:
        avg=db.execute("SELECT AVG(score) FROM credit_scores WHERE lender_id=?",(lid,)).fetchone()[0]
        total=db.execute("SELECT COUNT(*) FROM customers WHERE lender_id=?",(lid,)).fetchone()[0]
        high=db.execute("SELECT COUNT(*) FROM credit_scores WHERE lender_id=? AND grade IN ('D','E')",(lid,)).fetchone()[0]
        over=db.execute("SELECT COUNT(*) FROM credit_scores WHERE lender_id=? AND over_indebted=1",(lid,)).fetchone()[0]
        thin=db.execute("SELECT COUNT(*) FROM credit_scores WHERE lender_id=? AND confidence_pct<40",(lid,)).fetchone()[0]
    return jsonify({'portfolio_health':{'avg_score':round(avg or 641,1),'total_customers':total,
        'high_risk_pct':round((high/max(1,total))*100,1),'thin_file_pct':round((thin/max(1,total))*100,1)},
        'insights':[
            {'type':'opportunity','title':'Highest ROI Segment','confidence':87,
             'body':'Informal traders Nairobi/Mombasa score 580–680 show 94% repayment. KSh 10K–30K revolving facility recommended.'},
            {'type':'risk','title':'Multi-Platform Debt Cluster','confidence':91,'affected_customers':over,
             'body':f'{over} customers show simultaneous Fuliza+Branch+KCB borrowing. Projected default: 34%.'},
            {'type':'strategy','title':'Optimal Disbursement Window','confidence':83,
             'body':'Loans disbursed 26th–2nd show 2.3× lower default. Align disbursements to income arrival windows.'},
            {'type':'strategy','title':'Graduated Limits','confidence':78,
             'body':'Starting at 30% of AI max, increasing 20% per on-time repayment cuts first-loan defaults by 41%.'},
            {'type':'opportunity','title':'Thin-File Unlock','confidence':74,'affected_customers':thin,
             'body':f'{thin} customers have M-Pesa history but no statement. SMS consent could unlock significant new credit.'},
        ],'generated_at':datetime.utcnow().isoformat()+'Z'})

@app.route('/api/v3/insights/lending-strategy', methods=['GET'])
@require_auth
def lending_strategy():
    return jsonify({'purpose_performance':[
        {'purpose':'school_fees','repayment_rate':97.2,'avg_score':762,'recommended_limit':100000,'grade':'A'},
        {'purpose':'business_stock','repayment_rate':93.1,'avg_score':718,'recommended_limit':150000,'grade':'A'},
        {'purpose':'medical','repayment_rate':91.4,'avg_score':701,'recommended_limit':80000,'grade':'B'},
        {'purpose':'rent','repayment_rate':84.7,'avg_score':655,'recommended_limit':50000,'grade':'B'},
        {'purpose':'agriculture','repayment_rate':82.1,'avg_score':638,'recommended_limit':75000,'grade':'C'},
        {'purpose':'consumption','repayment_rate':78.3,'avg_score':612,'recommended_limit':20000,'grade':'C'},
        {'purpose':'unknown','repayment_rate':61.0,'avg_score':541,'recommended_limit':10000,'grade':'D'},
    ],'geographic_risk':[
        {'county':'Nairobi','default_rate':7.1,'avg_score':661,'risk':'low'},
        {'county':'Mombasa','default_rate':8.4,'avg_score':648,'risk':'low'},
        {'county':'Kisumu','default_rate':12.1,'avg_score':623,'risk':'medium'},
        {'county':'Nakuru','default_rate':13.8,'avg_score':607,'risk':'medium'},
        {'county':'Rural','default_rate':19.4,'avg_score':571,'risk':'high'},
    ]})

# ════════════════════════════════════════════════════════════════
# EDUCATION
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/education', methods=['GET'])
@require_auth
def list_education():
    lid=g.lender_id; aud=request.args.get('audience'); lang=request.args.get('language')
    with get_db() as db:
        q="SELECT * FROM education_modules WHERE (lender_id=? OR is_global=1) AND is_published=1"
        params=[lid]
        if aud: q+=" AND (audience=? OR audience='both')"; params.append(aud)
        if lang: q+=" AND language=?"; params.append(lang)
        rows=db.execute(q+" ORDER BY created_at DESC",params).fetchall()
    return jsonify(rows_to_list(rows))

@app.route('/api/v3/education', methods=['POST'])
@require_auth
def create_education():
    data=sanitise_dict(request.get_json() or {},{'title':300,'content':50000})
    if not data.get('title') or not data.get('content'): return jsonify({'error':'title and content required'}),400
    mid=str(uuid.uuid4())
    with get_db() as db:
        db.execute("INSERT INTO education_modules(id,lender_id,title,content,audience,category,language,ai_generated,is_published,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (mid,g.lender_id,data['title'],data['content'],data.get('audience','customer'),data.get('category','credit_scoring'),data.get('language','en'),data.get('ai_generated',False),data.get('is_published',False),g.user.get('user_id')))
    return jsonify({'module_id':mid,'status':'created'}),201

@app.route('/api/v3/education/<mid>', methods=['GET'])
@require_auth
def get_education(mid):
    with get_db() as db:
        row=db.execute("SELECT * FROM education_modules WHERE id=?",(mid,)).fetchone()
        if not row: return jsonify({'error':'Not found'}),404
        db.execute("UPDATE education_modules SET view_count=view_count+1 WHERE id=?",(mid,))
    return jsonify(row_to_dict(row))

# ════════════════════════════════════════════════════════════════
# BILLING ENDPOINTS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/billing/usage', methods=['GET'])
@require_auth
def billing_usage():
    return jsonify(usage_meter.get_summary(g.lender_id))

@app.route('/api/v3/billing/plans', methods=['GET'])
def billing_plans():
    return jsonify({'plans':PLANS,'currency':'KES','vat_pct':16})

@app.route('/api/v3/billing/invoices', methods=['GET'])
@require_auth
def list_invoices():
    with get_db() as db:
        rows=db.execute("SELECT * FROM invoices WHERE lender_id=? ORDER BY created_at DESC",(g.lender_id,)).fetchall()
    return jsonify(rows_to_list(rows))

@app.route('/api/v3/billing/invoices/generate', methods=['POST'])
@require_auth
def generate_invoice():
    inv=invoice_engine.generate(g.lender_id)
    if not inv: return jsonify({'error':'No active subscription'}),400
    return jsonify(inv),201

@app.route('/api/v3/billing/invoices/<inv_id>/pay/mpesa', methods=['POST'])
@require_auth
def pay_invoice_mpesa(inv_id):
    data=request.get_json() or {}
    phone=data.get('phone','')
    if not phone: return jsonify({'error':'phone required'}),400
    with get_db() as db:
        inv=db.execute("SELECT * FROM invoices WHERE id=? AND lender_id=?",(inv_id,g.lender_id)).fetchone()
    if not inv: return jsonify({'error':'Invoice not found'}),404
    inv=dict(inv)
    result=mpesa_stk.push(phone,inv['total_ksh'],inv_id)
    return jsonify(result)

@app.route('/api/v3/billing/subscription', methods=['GET'])
@require_auth
def get_subscription():
    with get_db() as db:
        sub=db.execute("SELECT * FROM lender_subscriptions WHERE lender_id=? ORDER BY started_at DESC LIMIT 1",(g.lender_id,)).fetchone()
    if not sub: return jsonify({'status':'no_subscription','plans_url':'/api/v3/billing/plans'})
    s=dict(sub); plan=PLANS.get(s['plan'],PLANS['starter'])
    return jsonify({**s,'plan_details':plan})

@app.route('/api/v3/billing/subscription/upgrade', methods=['POST'])
@require_auth
def upgrade_subscription():
    data=request.get_json() or {}; new_plan=data.get('plan')
    if new_plan not in PLANS: return jsonify({'error':f'Invalid plan. Choose: {list(PLANS.keys())}'}),400
    with get_db() as db:
        db.execute("UPDATE lender_subscriptions SET plan=?,updated_at=CURRENT_TIMESTAMP WHERE lender_id=? AND status IN ('active','trialing')",(new_plan,g.lender_id))
    _audit(f'upgrade_plan:{new_plan}')
    return jsonify({'success':True,'plan':new_plan,'message':f'Upgraded to {PLANS[new_plan]["name"]}. Invoice will reflect next billing cycle.'})

# ════════════════════════════════════════════════════════════════
# KYB ONBOARDING
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/kyb/apply', methods=['POST'])
@require_auth
def kyb_apply():
    data=sanitise_dict(request.get_json() or {})
    result=kyb_engine.submit(g.lender_id,data)
    return jsonify(result),201

@app.route('/api/v3/kyb/status', methods=['GET'])
@require_auth
def kyb_status():
    return jsonify(kyb_engine.get_status(g.lender_id))

@app.route('/api/v3/kyb/<lender_id>/approve', methods=['POST'])
@require_auth
def kyb_approve(lender_id):
    if g.user.get('role')!='admin': return jsonify({'error':'Admin only'}),403
    data=request.get_json() or {}
    result=kyb_engine.approve(lender_id,g.user.get('user_id'),data.get('plan','starter'),data.get('notes',''))
    return jsonify(result)

@app.route('/api/v3/onboarding', methods=['GET'])
@require_auth
def onboarding_status():
    with get_db() as db:
        row=db.execute("SELECT * FROM onboarding_progress WHERE lender_id=?",(g.lender_id,)).fetchone()
    if not row:
        with get_db() as db:
            db.execute("INSERT OR IGNORE INTO onboarding_progress(lender_id) VALUES(?)",(g.lender_id,))
        return jsonify({'kyb_done':False,'plan_chosen':False,'api_key_created':False,'first_score_run':False,'webhook_set':False,'team_invited':False,'pct':0})
    r=dict(row); steps=['kyb_done','plan_chosen','api_key_created','first_score_run','webhook_set','team_invited']
    done=sum(1 for s in steps if r.get(s))
    return jsonify({**r,'steps_complete':done,'steps_total':len(steps),'pct':round(done/len(steps)*100)})

# ════════════════════════════════════════════════════════════════
# COMPLIANCE
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/compliance/consent/<cid>', methods=['POST'])
@require_auth
def record_consent(cid):
    data=request.get_json() or {}
    result=consent_manager.record(cid,g.lender_id,data.get('data_types',['sms_data','mpesa_history']),data.get('channel','app'),request.remote_addr,request.headers.get('User-Agent',''))
    return jsonify(result),201

@app.route('/api/v3/compliance/consent/<cid>', methods=['GET'])
@require_auth
def get_consent(cid):
    return jsonify(consent_manager.status(cid,g.lender_id))

@app.route('/api/v3/compliance/consent/<cid>/withdraw', methods=['POST'])
@require_auth
def withdraw_consent(cid):
    data=request.get_json() or {}
    return jsonify(consent_manager.withdraw(cid,g.lender_id,data.get('reason','')))

@app.route('/api/v3/compliance/erasure/<cid>', methods=['POST'])
@require_auth
def request_erasure(cid):
    result=erasure_engine.request(cid,g.lender_id,g.user.get('user_id',''))
    _audit('erasure_request')
    return jsonify(result),201

@app.route('/api/v3/compliance/dpia', methods=['GET'])
@require_auth
def get_dpia():
    return jsonify(dpia_tracker.status())

@app.route('/api/v3/compliance/dpia/<item_id>/complete', methods=['POST'])
@require_auth
def complete_dpia(item_id):
    if g.user.get('role')!='admin': return jsonify({'error':'Admin only'}),403
    data=request.get_json() or {}
    return jsonify(dpia_tracker.mark_complete(item_id,g.user.get('email',''),data.get('notes','')))

@app.route('/api/v3/compliance/crb-report', methods=['GET'])
@require_auth
def get_crb_reportable():
    return jsonify({'reportable':crb_reporter.get_reportable(g.lender_id)})

@app.route('/api/v3/compliance/crb-report', methods=['POST'])
@require_auth
def generate_crb_report():
    return jsonify(crb_reporter.generate(g.lender_id))

@app.route('/api/v3/compliance/bias-audit', methods=['POST'])
@require_auth
def run_bias_audit():
    return jsonify(bias_auditor.run_audit(g.lender_id))

# ════════════════════════════════════════════════════════════════
# DATA SOURCES, API KEYS, WEBHOOKS, ANALYTICS, SETTINGS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/data-sources', methods=['GET'])
@require_auth
def list_data_sources():
    with get_db() as db:
        rows=db.execute("SELECT * FROM data_source_connections WHERE lender_id=? ORDER BY status,source_name",(g.lender_id,)).fetchall()
    return jsonify(rows_to_list(rows))

@app.route('/api/v3/api-keys', methods=['GET'])
@require_auth
def list_api_keys():
    with get_db() as db:
        rows=db.execute("SELECT id,key_prefix,label,environment,scopes,is_active,last_used,created_at FROM api_keys WHERE lender_id=? ORDER BY created_at DESC",(g.lender_id,)).fetchall()
    return jsonify(rows_to_list(rows))

@app.route('/api/v3/api-keys', methods=['POST'])
@require_auth
def create_api_key():
    data=request.get_json() or {}; env=data.get('environment','production')
    raw=f"sk_{'live' if env=='production' else 'test'}_{uuid.uuid4().hex}"
    kid=str(uuid.uuid4())
    with get_db() as db:
        db.execute("INSERT INTO api_keys(id,lender_id,key_hash,key_prefix,label,environment,scopes,rate_limit,is_active) VALUES(?,?,?,?,?,?,?,?,1)",
            (kid,g.lender_id,hash_api_key(raw),raw[:12],data.get('label','New Key'),env,json.dumps(data.get('scopes',['score','read'])),data.get('rate_limit',1000)))
    try:
        with get_db() as db:
            db.execute("UPDATE onboarding_progress SET api_key_created=1,updated_at=CURRENT_TIMESTAMP WHERE lender_id=?",(g.lender_id,))
    except: pass
    return jsonify({'key_id':kid,'key':raw,'message':'Save this key — shown only once.'}),201

@app.route('/api/v3/api-keys/<kid>', methods=['DELETE'])
@require_auth
def revoke_api_key(kid):
    with get_db() as db:
        db.execute("UPDATE api_keys SET is_active=0 WHERE id=? AND lender_id=?",(kid,g.lender_id))
    return jsonify({'success':True,'message':'Key revoked'})

@app.route('/api/v3/webhooks', methods=['GET'])
@require_auth
def list_webhooks():
    with get_db() as db:
        rows=db.execute("SELECT * FROM webhooks WHERE lender_id=? ORDER BY created_at DESC",(g.lender_id,)).fetchall()
    return jsonify(rows_to_list(rows))

@app.route('/api/v3/webhooks', methods=['POST'])
@require_auth
def create_webhook():
    data=sanitise_dict(request.get_json() or {})
    if not data.get('url'): return jsonify({'error':'url required'}),400
    wid=str(uuid.uuid4()); secret=f"whsec_{uuid.uuid4().hex}"
    with get_db() as db:
        db.execute("INSERT INTO webhooks(id,lender_id,url,events,secret,is_active,retry_count) VALUES(?,?,?,?,?,1,3)",
            (wid,g.lender_id,data['url'],json.dumps(data.get('events',['score.completed','risk.flag'])),secret))
    try:
        with get_db() as db:
            db.execute("UPDATE onboarding_progress SET webhook_set=1,updated_at=CURRENT_TIMESTAMP WHERE lender_id=?",(g.lender_id,))
    except: pass
    return jsonify({'webhook_id':wid,'secret':secret,'message':'Use this secret for HMAC-SHA256 signature verification'}),201

@app.route('/api/v3/analytics/portfolio', methods=['GET'])
@require_auth
def portfolio_analytics():
    lid=g.lender_id
    with get_db() as db:
        dist=db.execute("SELECT SUM(CASE WHEN score>=750 THEN 1 ELSE 0 END) excellent,SUM(CASE WHEN score>=670 AND score<750 THEN 1 ELSE 0 END) good,SUM(CASE WHEN score>=580 AND score<670 THEN 1 ELSE 0 END) fair,SUM(CASE WHEN score<580 THEN 1 ELSE 0 END) poor,COUNT(*) total,AVG(score) avg_score,MIN(score) min_score,MAX(score) max_score FROM credit_scores WHERE lender_id=?",(lid,)).fetchone()
        loans=db.execute("SELECT status,COUNT(*) n,SUM(amount_ksh) total FROM loan_applications WHERE lender_id=? GROUP BY status",(lid,)).fetchall()
        counties=db.execute("SELECT c.county,COUNT(*) n,AVG(cs.score) avg_score FROM customers c LEFT JOIN credit_scores cs ON cs.customer_id=c.id WHERE c.lender_id=? GROUP BY c.county ORDER BY n DESC LIMIT 10",(lid,)).fetchall()
    return jsonify({'score_distribution':row_to_dict(dist),'loan_performance':rows_to_list(loans),'top_counties':rows_to_list(counties)})

@app.route('/api/v3/audit-log', methods=['GET'])
@require_auth
def audit_log():
    if g.user.get('role') not in ('admin','manager'): return jsonify({'error':'Insufficient permissions'}),403
    page=int(request.args.get('page',1))
    with get_db() as db:
        rows=db.execute("SELECT * FROM audit_log WHERE lender_id=? ORDER BY created_at DESC LIMIT 500",(g.lender_id,)).fetchall()
    return jsonify(paginate(rows_to_list(rows),page,50))

@app.route('/api/v3/lender', methods=['GET'])
@require_auth
def get_lender():
    with get_db() as db:
        row=db.execute("SELECT * FROM lenders WHERE id=?",(g.lender_id,)).fetchone()
    return jsonify(row_to_dict(row))

@app.route('/api/v3/lender', methods=['PUT'])
@require_auth
def update_lender():
    if g.user.get('role')!='admin': return jsonify({'error':'Admin role required'}),403
    data=sanitise_dict(request.get_json() or {})
    with get_db() as db:
        db.execute("UPDATE lenders SET risk_appetite=COALESCE(?,risk_appetite),min_score_threshold=COALESCE(?,min_score_threshold),max_loan_limit_ksh=COALESCE(?,max_loan_limit_ksh),updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (data.get('risk_appetite'),data.get('min_score_threshold'),data.get('max_loan_limit_ksh'),g.lender_id))
    return jsonify({'success':True})

# ════════════════════════════════════════════════════════════════
# JOBS / WORKERS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/jobs/<job_id>', methods=['GET'])
@require_auth
def get_job(job_id):
    with get_db() as db:
        row=db.execute("SELECT * FROM worker_jobs WHERE id=? AND lender_id=?",(job_id,g.lender_id)).fetchone()
    if not row: return jsonify({'error':'Job not found'}),404
    return jsonify(row_to_dict(row))

@app.route('/api/v3/jobs', methods=['GET'])
@require_auth
def list_jobs():
    with get_db() as db:
        rows=db.execute("SELECT * FROM worker_jobs WHERE lender_id=? ORDER BY created_at DESC LIMIT 50",(g.lender_id,)).fetchall()
    return jsonify(rows_to_list(rows))

# ════════════════════════════════════════════════════════════════
# CALLBACKS
# ════════════════════════════════════════════════════════════════
@app.route('/api/v3/callbacks/mpesa/payment', methods=['POST'])
def mpesa_payment_callback():
    payload=request.get_json() or {}
    result=mpesa_stk.handle_callback(payload)
    return jsonify(result)

def create_app():
    init_db()
    seed_demo_data()
    # Start background worker
    try:
        from workers.jobs import queue
        queue.start_background(poll_interval=5)
        logger.info("Background worker started")
    except Exception as e:
        logger.warning(f"Worker start failed: {e}")
    logger.info("KreditaAI SaaS v3 ready")
    return app
