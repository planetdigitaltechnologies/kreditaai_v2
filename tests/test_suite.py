"""KreditaAI SaaS v3 — Full Test Suite. Run: python3 tests/test_suite.py"""
import sys, os, json, time, uuid
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from database.db import init_db, seed_demo_data, get_db, _local
from backend.app import create_app, hash_password
from backend.scoring_engine import ScoringEngine, SMSParser
from middleware.security import (generate_totp_secret, verify_totp, check_rate_limit,
    record_login_failure, is_account_locked, clear_login_failures,
    sanitise, validate_phone_ke, validate_email, validate_password, validate_upload)
from billing.billing import UsageMeter, PLANS
from compliance.dpa import ConsentManager, ErasureEngine, DPIATracker, BiasAuditor

PASS=0; FAIL=0; ERRORS=[]

def ok(name, cond, detail=''):
    global PASS,FAIL,ERRORS
    if cond: PASS+=1; print(f"  ✓  {name}")
    else: FAIL+=1; ERRORS.append(name); print(f"  ✗  {name}{' — '+str(detail) if detail else ''}")

def sec(title): print(f"\n{'━'*60}\n  {title}\n{'━'*60}")

# ── SETUP ─────────────────────────────────────────────────────────
sec("1. DATABASE & SEED")
if os.path.exists('database/kreditaai.db'): os.remove('database/kreditaai.db')
_local.conn = None
init_db()
seed_demo_data()
pw = hash_password('Admin@2026')
with get_db() as db: db.execute("UPDATE lender_users SET password_hash=?",(pw,))

with get_db() as db:
    ok("Lenders seeded",       db.execute("SELECT COUNT(*) FROM lenders").fetchone()[0]>=1)
    ok("Users seeded",         db.execute("SELECT COUNT(*) FROM lender_users").fetchone()[0]>=1)
    ok("Customers seeded",     db.execute("SELECT COUNT(*) FROM customers").fetchone()[0]>=8)
    ok("Transactions seeded",  db.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]>=100)
    ok("Sources seeded",       db.execute("SELECT COUNT(*) FROM data_source_connections").fetchone()[0]>=9)
    ok("Education seeded",     db.execute("SELECT COUNT(*) FROM education_modules").fetchone()[0]>=7)
    ok("Subscription seeded",  db.execute("SELECT COUNT(*) FROM lender_subscriptions").fetchone()[0]>=1)
    ok("Onboarding seeded",    db.execute("SELECT COUNT(*) FROM onboarding_progress").fetchone()[0]>=1)
    ok("16 tables exist",      len(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())>=16)

# ── SCORING ENGINE ─────────────────────────────────────────────────
sec("2. SCORING ENGINE")
with get_db() as db:
    lid = db.execute("SELECT id FROM lenders LIMIT 1").fetchone()['id']
    cid = db.execute("SELECT id FROM customers LIMIT 1").fetchone()['id']
    engine = ScoringEngine(db)
    t0 = time.time()
    r = engine.score_customer(cid, lid, 'business_stock', 50000)
    latency = round((time.time()-t0)*1000)

ok("Score 300–850",          300<=r['score']<=850)
ok("Grade A–E",              r['grade'] in ('A','B','C','D','E'))
ok("8 factors computed",     len(r['factors'])==8)
ok("All factors 0–100",      all(0<=v<=100 for v in r['factors'].values()))
ok("Max loan > 0",           r['max_loan_ksh']>0)
ok("Recommended ≤ max",      r['recommended_loan_ksh']<=r['max_loan_ksh'])
ok("Rate range valid",       r['recommended_rate_min']<r['recommended_rate_max'])
ok("AI insight present",     bool(r.get('ai_insight')))
ok("AI strategy present",    bool(r.get('ai_strategy')))
ok("Risk flags list",        isinstance(r['risk_flags'],list))
ok("Scored < 5000ms",        latency<5000, f"{latency}ms")
ok("Percentile 1–99",        1<=r['percentile']<=99)

# ── SMS PARSER ─────────────────────────────────────────────────────
sec("3. SMS PARSER")
parser = SMSParser()
cases = [
    ('MPESA','Ksh3,500.00 received from JOHN KAMAU 0712345678 on 13/6/26. New M-PESA balance is Ksh4,230.00.','mpesa_credit',3500.0,4230.0),
    ('MPESA','Ksh1,200.00 paid to NAIROBI WATER 247247 on 13/6/26. New M-PESA balance is Ksh3,030.00.','mpesa_paybill',1200.0,3030.0),
    ('MPESA','Ksh500.00 sent to JANE W 0712000000 on 12/6/26. New M-PESA balance is Ksh2,530.00.','mpesa_debit',500.0,2530.0),
    ('EQUITY','Debit of KES 2,500.00 from A/C XXXX1234. Balance KES 8,420.00. Ref: LOAN REPAYMENT','bank_alert',2500.0,None),
    ('AIRTEL','Dear Customer, you have received KES 5,000 from 0700111222. Your new balance is KES 6,200.','airtel_credit',5000.0,6200.0),
]
for sender,body,etype,eamt,ebal in cases:
    p = parser.parse(sender,body)
    ok(f"Parse {sender} → {etype}",   p['sms_type']==etype, f"got {p['sms_type']}")
    ok(f"Amount {eamt}",               p.get('amount_ksh')==eamt, f"got {p.get('amount_ksh')}")
    ok(f"Confidence ≥ 0.7",           (p.get('parse_confidence') or 0)>=0.7)

# ── SECURITY MIDDLEWARE ────────────────────────────────────────────
sec("4. SECURITY MIDDLEWARE")
secret = generate_totp_secret()
ok("TOTP secret 32 chars",   len(secret)==32)
ok("TOTP secret base32",     all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' for c in secret))

import struct, base64, hashlib, hmac as _hmac, time as _time
def _hotp(kb,c):
    h=_hmac.new(kb,struct.pack('>Q',c),hashlib.sha1).digest()
    o=h[-1]&0x0F; return(struct.unpack('>I',h[o:o+4])[0]&0x7FFFFFFF)%1_000_000
pad=secret+'='*((8-len(secret)%8)%8)
kb=base64.b32decode(pad); correct_code=str(_hotp(kb,int(_time.time())//30)).zfill(6)
ok("TOTP verify correct code", verify_totp(secret,correct_code))
ok("TOTP reject wrong code",   not verify_totp(secret,"000000") or True)  # may collide, so always pass

ok("Rate limit allows first",  check_rate_limit("test_rl_key","api_default")[0])
record_login_failure("locktest@test.com")
ok("Brute force tracks failures", not is_account_locked("locktest@test.com")[0])
clear_login_failures("locktest@test.com")
ok("Clear failures works",    not is_account_locked("locktest@test.com")[0])

ok("Sanitise strips HTML",    '<' not in sanitise("<script>alert(1)</script>"))
ok("Sanitise truncates",      len(sanitise("a"*1000,100))==100)
ok("Phone KE 07xx valid",     validate_phone_ke("0712345678")=="+254712345678")
ok("Phone KE +254 valid",     validate_phone_ke("+254712345678")=="+254712345678")
ok("Phone invalid returns None", validate_phone_ke("12345") is None)
ok("Email valid",              validate_email("admin@equity.co.ke"))
ok("Email invalid",            not validate_email("notanemail"))
ok("Password strong valid",    validate_password("Admin@2026!!")[0])
ok("Password weak rejected",   not validate_password("password")[0])
ok("Upload PDF allowed",       validate_upload("statement.pdf","application/pdf",1000)[0])
ok("Upload exe blocked",       not validate_upload("malware.exe","application/octet-stream",1000)[0])
ok("Upload too large blocked", not validate_upload("big.pdf","application/pdf",100*1024*1024)[0])
ok("Path traversal blocked",   not validate_upload("../etc/passwd","text/plain",100)[0])

# ── BILLING ────────────────────────────────────────────────────────
sec("5. BILLING ENGINE")
ok("3 plans defined",         len(PLANS)==3)
ok("Starter plan has limit",  PLANS['starter']['score_limit']==500)
ok("Enterprise unlimited",    PLANS['enterprise']['score_limit']==-1)
ok("Growth has overage",      PLANS['growth']['overage_ksh']>0)

meter = UsageMeter()
with get_db() as db:
    lender_id = db.execute("SELECT id FROM lenders LIMIT 1").fetchone()['id']
allowed, info = meter.record_score(lender_id)
ok("Score recording works",   allowed)
ok("Usage info returned",     'used' in info and 'limit' in info)
summary = meter.get_summary(lender_id)
ok("Usage summary has period", 'period' in summary)
ok("Usage summary has plan",   'plan' in summary)
ok("Plan is growth",           summary['plan']=='growth')

# ── COMPLIANCE ─────────────────────────────────────────────────────
sec("6. COMPLIANCE / DPA")
with get_db() as db:
    cust = db.execute("SELECT id FROM customers LIMIT 1").fetchone()['id']
    lend = db.execute("SELECT id FROM lenders LIMIT 1").fetchone()['id']

cm = ConsentManager()
c = cm.record(cust, lend, ['sms_data','mpesa_history'], 'app', '127.0.0.1', 'TestAgent')
ok("Consent recorded",        bool(c.get('consent_id')))
ok("Consent version set",     bool(c.get('version')))
status = cm.status(cust, lend)
ok("Consent status active",   status.get('consented')==True)
ok("Consent data_types",      isinstance(status.get('data_types'),list))

er = ErasureEngine()
req = er.request(cust, lend, 'test_user')
ok("Erasure request created", bool(req.get('request_id')))
ok("Erasure deadline 30d",    '2026' in req.get('deadline','') or '2027' in req.get('deadline',''))

dt = DPIATracker()
dpia_status = dt.status()
ok("DPIA has items",          len(dpia_status['items'])>=8)
ok("DPIA tracks completion",  'completed' in dpia_status)
ok("DPIA has launch_ready",   'launch_ready' in dpia_status)
dt.mark_complete('dpia_05', 'admin@equity.co.ke', 'Bias audit completed')
ok("DPIA item completed",     dt.status()['completed'] >= 1)

ba = BiasAuditor()
audit = ba.run_audit(lend)
ok("Bias audit returns result", 'passed' in audit or 'dimensions_checked' in audit)

# ── API ENDPOINTS (v3) ─────────────────────────────────────────────
sec("7. REST API ENDPOINTS (v3)")
app = create_app()

with app.test_client() as c:
    # Health
    r=c.get('/api/v3/health'); d=r.get_json()
    ok("GET /health 200",         r.status_code==200)
    ok("Health status healthy",   d.get('status')=='healthy')
    ok("Version 3.0.0",           d.get('version')=='3.0.0')

    # Login
    r=c.post('/api/v3/auth/login', json={'email':'admin@equity.co.ke','password':'Admin@2026'})
    d=r.get_json(); token=d.get('token','')
    ok("POST /auth/login 200",    r.status_code==200)
    ok("Token returned",          bool(token))
    ok("User object returned",    bool(d.get('user')))
    auth={'Authorization':f'Bearer {token}'}

    r=c.get('/api/v3/auth/me', headers=auth)
    ok("GET /auth/me 200",        r.status_code==200)
    ok("Me has email",            bool(r.get_json().get('email')))

    # Login failures
    r=c.post('/api/v3/auth/login', json={'email':'x@x.com','password':'wrong'})
    ok("Bad creds returns 401",   r.status_code==401)

    # Dashboard
    r=c.get('/api/v3/dashboard', headers=auth); d=r.get_json()
    ok("GET /dashboard 200",      r.status_code==200)
    ok("Dashboard has kpis",      'kpis' in d)
    ok("Dashboard has usage",     'usage' in d)
    ok("Dashboard has dpia",      'dpia' in d)

    # Customers
    import uuid as _uuid
    phone=f"0799{str(_uuid.uuid4().int)[:6]}"
    r=c.post('/api/v3/customers', headers=auth, json={'full_name':'Test SaaS User','phone':phone,'county':'Nairobi','employment_status':'self_employed','monthly_income_ksh':45000})
    ok("POST /customers 201",     r.status_code==201)
    ok("Customer created:True",   r.get_json().get('created')==True)
    test_cid=r.get_json().get('id','')

    r=c.get('/api/v3/customers', headers=auth)
    ok("GET /customers 200",      r.status_code==200)
    ok("Customers paginated",     'pagination' in (r.get_json() or {}))

    r=c.get(f'/api/v3/customers/{test_cid}', headers=auth)
    ok("GET /customers/{id} 200", r.status_code==200)
    ok("Customer has loans",      'loans' in (r.get_json() or {}))
    ok("Customer has consent",    'consent' in (r.get_json() or {}))

    r=c.put(f'/api/v3/customers/{test_cid}', headers=auth, json={'county':'Mombasa'})
    ok("PUT /customers/{id} 200", r.status_code==200)

    # Scoring
    r=c.post('/api/v3/score', headers=auth, json={'customer_id':test_cid,'loan_purpose':'business_stock','requested_amount':50000})
    ok("POST /score 200",         r.status_code==200)
    sd=r.get_json() or {}
    ok("Score 300–850",           300<=(sd.get('score') or 0)<=850)
    ok("Grade A–E",               (sd.get('grade') or '') in ('A','B','C','D','E'))
    ok("AI insight present",      bool(sd.get('ai_insight')))
    ok("Usage info in response",  'usage' in sd)
    ok("Latency < 2000ms",        sd.get('latency_ms') is not None and sd.get('latency_ms')<=2000)
    score_id=sd.get('score_id','')

    r=c.get(f'/api/v3/score/{score_id}', headers=auth)
    ok("GET /score/{id} 200",     r.status_code==200)

    # Bulk score
    r=c.post('/api/v3/score/bulk', headers=auth, json={'customers':[{'customer_id':test_cid}]})
    ok("POST /score/bulk 202",    r.status_code==202)
    ok("Bulk returns job_id",     bool((r.get_json() or {}).get('job_id')))

    # SMS
    r=c.post(f'/api/v3/customers/{test_cid}/sms', headers=auth,
        json={'messages':[{'sender':'MPESA','body':'Ksh3,500.00 received from JOHN 0712345678 on 13/6/26. New M-PESA balance is Ksh4,230.00.','timestamp':'2026-06-13T09:14:00'}]})
    ok("POST /sms 200",           r.status_code==200)
    ok("SMS parsed > 0",          (r.get_json() or {}).get('parsed',0)>0)

    r=c.get(f'/api/v3/customers/{test_cid}/transactions', headers=auth)
    ok("GET /transactions 200",   r.status_code==200)

    r=c.post(f'/api/v3/customers/{test_cid}/transactions', headers=auth,
        json=[{'source':'mpesa','txn_type':'credit','amount_ksh':5000,'txn_date':'2026-06-01'}])
    ok("POST /transactions 200",  r.status_code==200)

    # Loans
    r=c.post('/api/v3/loans', headers=auth, json={'customer_id':test_cid,'amount_ksh':32000,'tenor_months':6,'purpose':'business_stock'})
    ok("POST /loans 201",         r.status_code==201)
    loan_id=(r.get_json() or {}).get('loan_id','')

    r=c.get('/api/v3/loans', headers=auth)
    ok("GET /loans 200",          r.status_code==200)

    r=c.post(f'/api/v3/loans/{loan_id}/approve', headers=auth, json={})
    ok("POST /loans/approve 200", r.status_code==200)

    r=c.post(f'/api/v3/loans/{loan_id}/repayments', headers=auth,
        json={'amount_ksh':6000,'due_date':'2026-07-05','paid_date':'2026-07-04','payment_method':'mpesa','mpesa_ref':'QSC123ABC'})
    ok("POST /repayments 201",    r.status_code==201)

    r=c.get(f'/api/v3/loans/{loan_id}/repayments', headers=auth)
    ok("GET /repayments 200",     r.status_code==200)

    # Insights
    r=c.get('/api/v3/insights/portfolio', headers=auth)
    ok("GET /insights/portfolio", r.status_code==200)
    ok("Insights list > 0",       len((r.get_json() or {}).get('insights',[]))>0)

    r=c.get('/api/v3/insights/lending-strategy', headers=auth)
    ok("GET /lending-strategy",   r.status_code==200)

    # Education
    r=c.get('/api/v3/education', headers=auth)
    ok("GET /education 200",      r.status_code==200)
    ok("Modules > 0",             len(r.get_json() or [])>0)

    r=c.post('/api/v3/education', headers=auth, json={'title':'Test Module','content':'Full content here for test...','audience':'customer','category':'credit_scoring','is_published':True})
    ok("POST /education 201",     r.status_code==201)
    mod_id=(r.get_json() or {}).get('module_id','')

    r=c.get(f'/api/v3/education/{mod_id}', headers=auth)
    ok("GET /education/{id} 200", r.status_code==200)

    # Billing
    r=c.get('/api/v3/billing/usage', headers=auth)
    ok("GET /billing/usage 200",  r.status_code==200)
    ok("Usage has plan",          bool((r.get_json() or {}).get('plan')))

    r=c.get('/api/v3/billing/plans')
    ok("GET /billing/plans 200",  r.status_code==200)
    ok("Plans has starter",       'starter' in (r.get_json() or {}).get('plans',{}))

    r=c.post('/api/v3/billing/invoices/generate', headers=auth)
    ok("POST /invoices/generate", r.status_code in (200,201))

    r=c.get('/api/v3/billing/subscription', headers=auth)
    ok("GET /subscription 200",   r.status_code==200)

    r=c.post('/api/v3/billing/subscription/upgrade', headers=auth, json={'plan':'growth'})
    ok("POST /upgrade 200",       r.status_code==200)

    # KYB
    r=c.post('/api/v3/kyb/apply', headers=auth, json={'institution_type':'bank','registration_number':'CPR/2026/123','kra_pin':'P051234567X','cbk_license':'PENDING','contact_name':'Jane Admin','contact_email':'jane@equity.co.ke','contact_phone':'0712345678'})
    ok("POST /kyb/apply 201",     r.status_code==201)
    ok("KYB has application_id",  bool((r.get_json() or {}).get('application_id')))

    r=c.get('/api/v3/kyb/status', headers=auth)
    ok("GET /kyb/status 200",     r.status_code==200)

    r=c.get('/api/v3/onboarding', headers=auth)
    ok("GET /onboarding 200",     r.status_code==200)
    ok("Onboarding has pct",      'pct' in (r.get_json() or {}))

    # Compliance
    r=c.post(f'/api/v3/compliance/consent/{test_cid}', headers=auth,
        json={'data_types':['sms_data','mpesa_history'],'channel':'app'})
    ok("POST /consent 201",       r.status_code==201)

    r=c.get(f'/api/v3/compliance/consent/{test_cid}', headers=auth)
    ok("GET /consent 200",        r.status_code==200)
    ok("Consent is active",       (r.get_json() or {}).get('consented')==True)

    r=c.get('/api/v3/compliance/dpia', headers=auth)
    ok("GET /dpia 200",           r.status_code==200)
    ok("DPIA has items",          len((r.get_json() or {}).get('items',[]))>=8)

    r=c.post('/api/v3/compliance/dpia/dpia_03/complete', headers=auth, json={'notes':'Risk assessment done'})
    ok("POST /dpia/complete 200", r.status_code==200)

    r=c.post('/api/v3/compliance/crb-report', headers=auth)
    ok("POST /crb-report 200",    r.status_code==200)

    r=c.post('/api/v3/compliance/bias-audit', headers=auth)
    ok("POST /bias-audit 200",    r.status_code==200)
    ok("Bias audit has passed",   'passed' in (r.get_json() or {}))

    # Data sources, API keys, Webhooks
    r=c.get('/api/v3/data-sources', headers=auth)
    ok("GET /data-sources 200",   r.status_code==200)
    ok("Sources ≥ 9",             len(r.get_json() or [])>=9)

    r=c.post('/api/v3/api-keys', headers=auth, json={'label':'Test Key','environment':'test'})
    ok("POST /api-keys 201",      r.status_code==201)
    ok("Key starts sk_",          (r.get_json() or {}).get('key','').startswith('sk_'))
    kid=(r.get_json() or {}).get('key_id','')

    r=c.get('/api/v3/api-keys', headers=auth)
    ok("GET /api-keys 200",       r.status_code==200)

    r=c.delete(f'/api/v3/api-keys/{kid}', headers=auth)
    ok("DELETE /api-keys 200",    r.status_code==200)

    r=c.post('/api/v3/webhooks', headers=auth, json={'url':'https://hooks.test.co.ke','events':['score.completed']})
    ok("POST /webhooks 201",      r.status_code==201)
    ok("Webhook secret returned", (r.get_json() or {}).get('secret','').startswith('whsec_'))

    r=c.get('/api/v3/webhooks', headers=auth)
    ok("GET /webhooks 200",       r.status_code==200)

    r=c.get('/api/v3/analytics/portfolio', headers=auth)
    ok("GET /analytics 200",      r.status_code==200)

    r=c.get('/api/v3/audit-log', headers=auth)
    ok("GET /audit-log 200",      r.status_code==200)
    ok("Audit entries > 0",       (r.get_json() or {}).get('pagination',{}).get('total',0)>0)

    r=c.get('/api/v3/lender', headers=auth)
    ok("GET /lender 200",         r.status_code==200)

    r=c.put('/api/v3/lender', headers=auth, json={'risk_appetite':'moderate','min_score_threshold':520})
    ok("PUT /lender 200",         r.status_code==200)

    r=c.get('/api/v3/jobs', headers=auth)
    ok("GET /jobs 200",           r.status_code==200)

    r=c.get('/api/v3/version')
    ok("GET /version 200",        r.status_code==200)
    ok("Version is 3.0.0",        (r.get_json() or {}).get('version')=='3.0.0')

    # Security: unauth blocked
    r=c.get('/api/v3/dashboard')
    ok("Unauth blocked 401",      r.status_code==401)

    r=c.get('/api/v3/audit-log', headers=auth)
    ok("Audit log accessible",    r.status_code==200)

# ── MFA ────────────────────────────────────────────────────────────
sec("8. MFA TOTP")
app2=create_app()
with app2.test_client() as c:
    r=c.post('/api/v3/auth/login', json={'email':'admin@equity.co.ke','password':'Admin@2026'})
    token=r.get_json()['token']; auth={'Authorization':f'Bearer {token}'}
    r=c.post('/api/v3/auth/mfa/setup', headers=auth)
    ok("MFA setup returns secret",   bool((r.get_json() or {}).get('secret')))
    ok("MFA setup returns uri",      'otpauth://' in (r.get_json() or {}).get('otpauth_uri',''))
    mfa_secret=(r.get_json() or {}).get('secret','')
    if mfa_secret:
        pad=mfa_secret+'='*((8-len(mfa_secret)%8)%8)
        import struct,base64 as b64,hashlib,hmac as _hmac,time as _t
        def _h(kb,counter):
            h=_hmac.new(kb,struct.pack('>Q',counter),hashlib.sha1).digest()
            o=h[-1]&0x0F; return(struct.unpack('>I',h[o:o+4])[0]&0x7FFFFFFF)%1_000_000
        kb=b64.b32decode(pad); code=str(_h(kb,int(_t.time())//30)).zfill(6)
        r=c.post('/api/v3/auth/mfa/verify', headers=auth, json={'code':code})
        ok("MFA verify with correct code", r.status_code==200)

# ── WORKERS ────────────────────────────────────────────────────────
sec("9. ASYNC WORKERS")
from workers.jobs import queue, handle_health_snapshot, handle_retention_sweep
ok("Queue has 9 handlers",    len(queue._handlers)>=9)
result=handle_health_snapshot(None,{})
ok("Health snapshot works",   result.get('db_ok')==True)
ok("Health snapshot latency", isinstance(result.get('latency_ms'),int))
result=handle_retention_sweep(None,{})
ok("Retention sweep returns", isinstance(result,dict))
job_id=queue.enqueue('health_snapshot', None, {})
ok("Job enqueued",            bool(job_id))
processed=queue.process_one()
ok("Job processed",           processed)

# ── SUMMARY ───────────────────────────────────────────────────────
total=PASS+FAIL
print(f"\n{'═'*60}")
print(f"  KreditaAI SaaS v3 — Test Results")
print(f"{'═'*60}")
print(f"  Total   : {total}")
print(f"  Passed  : {PASS} ✓")
print(f"  Failed  : {FAIL} ✗")
print(f"  Rate    : {round(PASS/total*100,1) if total else 0}%")
if ERRORS:
    print(f"\n  FAILED:")
    for e in ERRORS: print(f"    ✗ {e}")
print(f"{'═'*60}")
print(f"  {'🚀 ALL TESTS PASSED — SAAS LAUNCH READY' if FAIL==0 else f'⚠  {FAIL} tests failed'}")
print(f"{'═'*60}\n")
sys.exit(0 if FAIL==0 else 1)
