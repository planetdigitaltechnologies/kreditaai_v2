"""KreditaAI SaaS v3 — Database Layer. SQLite dev, PostgreSQL production."""
import sqlite3, os, json, logging, threading, uuid, random, hashlib
from datetime import datetime, timedelta, date
from contextlib import contextmanager
from pathlib import Path

logger = logging.getLogger(__name__)
BASE_DIR = Path(__file__).parent.parent.resolve()
DB_PATH  = os.environ.get('DB_PATH', str(BASE_DIR / 'database' / 'kreditaai.db'))
_local   = threading.local()

def get_sqlite_conn():
    if not hasattr(_local,'conn') or _local.conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _local.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _local.conn.execute("PRAGMA foreign_keys=ON")
        _local.conn.execute("PRAGMA synchronous=NORMAL")
    return _local.conn

@contextmanager
def get_db():
    conn = get_sqlite_conn()
    try:
        yield conn; conn.commit()
    except Exception as e:
        conn.rollback(); logger.error(f"DB error: {e}"); raise

def init_db():
    schema_path = BASE_DIR / 'database' / 'schema.sql'
    with open(schema_path) as f: schema = f.read()
    lines = [l for l in schema.split('\n') if not l.strip().startswith('-- CREATE EXTENSION')]
    conn = get_sqlite_conn()
    for stmt in '\n'.join(lines).split(';'):
        stmt = stmt.strip()
        if stmt:
            try: conn.execute(stmt)
            except Exception as e:
                if 'already exists' not in str(e): logger.debug(f"Schema: {e}")
    conn.commit()
    logger.info(f"DB ready: {DB_PATH}")

def row_to_dict(row): return dict(row) if row else None
def rows_to_list(rows): return [dict(r) for r in rows]

def seed_demo_data():
    with get_db() as db:
        if db.execute("SELECT COUNT(*) FROM lenders").fetchone()[0] > 0:
            return None

    from backend.app import hash_password

    lender_id = str(uuid.uuid4())
    user_id   = str(uuid.uuid4())
    pw_hash   = hash_password('Admin@2026')

    with get_db() as db:
        # Lender
        db.execute("""INSERT INTO lenders(id,name,institution_type,cbk_license,email,phone,county,
            risk_appetite,min_score_threshold,max_loan_limit_ksh,is_active,is_verified)
            VALUES(?,?,?,?,?,?,?,?,?,?,1,1)""",
            (lender_id,'Equity Bank Kenya','bank','CBK/DCP/247/2022',
             'admin@equity.co.ke','+254711220000','Nairobi','moderate',500,5000000))

        # Admin user
        db.execute("""INSERT INTO lender_users(id,lender_id,full_name,email,password_hash,role,is_active)
            VALUES(?,?,'Equity Admin','admin@equity.co.ke',?,'admin',1)""",
            (user_id,lender_id,pw_hash))

        # API key
        raw = "sk_live_demo_k3a9b2c1d4e5f6a7b8"
        db.execute("""INSERT INTO api_keys(id,lender_id,key_hash,key_prefix,label,environment,scopes,rate_limit,is_active)
            VALUES(?,?,?,'sk_live','Default Key','production','["score","read","write","insights"]',1000,1)""",
            (str(uuid.uuid4()),lender_id,hashlib.sha256(raw.encode()).hexdigest()))

        # Subscription (trialing)
        db.execute("""INSERT INTO lender_subscriptions(id,lender_id,plan,status,started_at,trial_ends,next_billing)
            VALUES(?,?,'growth','trialing',CURRENT_TIMESTAMP,date('now','+14 days'),date('now','+14 days'))""",
            (str(uuid.uuid4()),lender_id))

        # Onboarding progress
        db.execute("""INSERT INTO onboarding_progress(lender_id,kyb_done,plan_chosen,api_key_created,updated_at)
            VALUES(?,1,1,1,CURRENT_TIMESTAMP)""", (lender_id,))

        # Data sources
        for s in [
            ('M-Pesa Daraja API','live_api','live','https://api.safaricom.co.ke/mpesa',94),
            ('Airtel Money API','live_api','live','https://openapi.airtel.africa',280),
            ('TransUnion CRB','live_api','live','https://ke.transunion.com/api',1100),
            ('Metropol CRB','live_api','live','https://api.metropol.co.ke',850),
            ('KCB Bank API','live_api','negotiating',None,None),
            ('Equity EazzyAPI','live_api','negotiating',None,None),
            ('PesaLink (IPSL)','live_api','pending',None,None),
            ('Bank PDF Upload','file_upload','live',None,None),
            ('SMS Parser','sms','live',None,None),
        ]:
            db.execute("INSERT INTO data_source_connections(id,lender_id,source_name,source_type,status,api_endpoint,avg_latency_ms) VALUES(?,?,?,?,?,?,?)",
                (str(uuid.uuid4()),lender_id,s[0],s[1],s[2],s[3],s[4]))

        # Customers
        custs = [
            ('Jane Wanjiku Muthoni','0712345678','12345678','female','Nairobi','self_employed',45000),
            ('John Kamau Njoroge','0723456789','23456789','male','Nairobi','employed_formal',85000),
            ('Mary Akinyi Otieno','0734567890','34567890','female','Kisumu','farmer',22000),
            ('Peter Ochieng Onyango','0745678901','45678901','male','Mombasa','casual',18000),
            ('Grace Njoroge Kariuki','0756789012','56789012','female','Nakuru','employed_formal',62000),
            ('David Mutua Mwangi','0767890123','67890123','male','Nairobi','self_employed',38000),
            ('Faith Chebet Rotich','0778901234','78901234','female','Eldoret','farmer',15000),
            ('Samuel Githinji Maina','0789012345','89012345','male','Thika','employed_formal',55000),
        ]
        cust_ids = []
        for c in custs:
            cid = str(uuid.uuid4())
            cust_ids.append(cid)
            db.execute("""INSERT INTO customers(id,lender_id,full_name,phone,national_id,gender,county,
                employment_status,monthly_income_ksh,consent_given,consent_timestamp)
                VALUES(?,?,?,?,?,?,?,?,?,1,CURRENT_TIMESTAMP)""",
                (cid,lender_id,c[0],c[1],c[2],c[3],c[4],c[5],c[6]))

        # Transactions
        random.seed(42)
        for cid in cust_ids[:3]:
            for i in range(60):
                d = (datetime.utcnow()-timedelta(days=random.randint(0,180))).strftime('%Y-%m-%d')
                db.execute("""INSERT INTO transactions(id,customer_id,lender_id,source,txn_type,
                    amount_ksh,balance_ksh,description,txn_date,month_year) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (str(uuid.uuid4()),cid,lender_id,
                     random.choice(['mpesa','mpesa','equity','airtel']),
                     random.choice(['credit','debit','utility','loan_repayment','airtime']),
                     round(random.uniform(200,15000),2),round(random.uniform(500,20000),2),
                     f'TXN-{i}',d,d[:7]))

        # SMS samples
        for s in [
            ('MPESA','Ksh3,500.00 received from JOHN KAMAU 0712345678 on 13/6/26. New M-PESA balance is Ksh4,230.00.','mpesa_credit',3500,4230),
            ('MPESA','Ksh1,200.00 paid to NAIROBI WATER 247247 on 13/6/26. New M-PESA balance is Ksh3,030.00.','mpesa_paybill',1200,3030),
            ('MPESA','Ksh500.00 sent to JANE W 0712000000 on 12/6/26. New M-PESA balance is Ksh2,530.00.','mpesa_debit',500,2530),
            ('EQUITY','Debit of KES 2,500.00 from A/C XXXX1234. Balance KES 8,420.00. Ref: LOAN REPAYMENT','bank_alert',2500,8420),
            ('MPESA','Ksh800.00 paid to KPLC PREPAID 888880 on 10/6/26. New M-PESA balance is Ksh1,730.00.','mpesa_paybill',800,1730),
        ]:
            db.execute("""INSERT INTO sms_messages(id,customer_id,lender_id,sender,body,sms_type,
                amount_ksh,balance_ksh,sms_timestamp,parsed,parse_confidence)
                VALUES(?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,1,0.95)""",
                (str(uuid.uuid4()),cust_ids[0],lender_id,s[0],s[1],s[2],s[3],s[4]))

        # Education modules
        for m in [
            ('Reading KreditaAI Score Reports','lender_team','credit_scoring','en'),
            ('Identifying Over-Indebtedness Early','lender_team','debt_management','en'),
            ('Jinsi Mkopo Unavyoathiri Skor Yako','customer','credit_scoring','sw'),
            ('How to Never Miss a Loan Payment','customer','repayment','en'),
            ('The Loan Cycle Trap — And How to Escape','customer','debt_management','en'),
            ('Kenya Regulatory Compliance 2026','lender_team','compliance','en'),
            ('Inclusive Lending Without Increasing Default','lender_team','inclusion','en'),
        ]:
            db.execute("""INSERT INTO education_modules(id,lender_id,title,content,audience,category,language,is_global,is_published)
                VALUES(?,?,?,?,?,?,?,1,1)""",
                (str(uuid.uuid4()),lender_id,m[0],f'Full module content: {m[0]}',m[1],m[2],m[3]))

        # Portfolio snapshot
        db.execute("""INSERT INTO portfolio_snapshots(id,lender_id,snapshot_date,total_customers,scored_customers,
            avg_score,total_disbursed_ksh,performing_ksh,at_risk_ksh,npls_ksh,default_rate)
            VALUES(?,?,date('now'),247,189,641.0,142000000,128000000,9800000,4200000,8.2)""",
            (str(uuid.uuid4()),lender_id))

        # DPIA — mark 3 items complete for demo
        for item in ['dpia_01','dpia_02','dpia_07']:
            db.execute("INSERT OR IGNORE INTO dpia_completions(requirement_id,completed_by,notes,completed_at) VALUES(?,?,?,CURRENT_TIMESTAMP)",
                (item,'admin@equity.co.ke','Completed during setup'))

        # Billing usage
        period = date.today().strftime('%Y-%m')
        db.execute("INSERT OR IGNORE INTO billing_usage(id,lender_id,period,scores_used,api_calls_used) VALUES(?,?,?,142,1840)",
            (str(uuid.uuid4()),lender_id,period))

        logger.info("Demo data seeded")
    return lender_id
