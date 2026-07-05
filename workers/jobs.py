"""
KreditaAI SaaS — Async Worker / Job Queue
Lightweight in-process queue (no Redis/Celery needed for launch).
Swap for Celery+Redis when scaling beyond single server.
"""
import sys,os,json,uuid,logging,threading,time
from datetime import datetime,timedelta
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.parent))
from database.db import get_db
logger=logging.getLogger('kreditaai.workers')

class JobQueue:
    """SQLite-backed job queue. Thread-safe. No external dependencies."""
    def __init__(self):
        self._running=False
        self._thread=None
        self._handlers={}

    def register(self,job_type,handler_fn):
        """Register a function to handle a job type."""
        self._handlers[job_type]=handler_fn

    def enqueue(self,job_type,lender_id=None,payload=None,delay_seconds=0):
        """Add job to queue."""
        scheduled=(datetime.utcnow()+timedelta(seconds=delay_seconds)).isoformat()
        job_id=str(uuid.uuid4())
        try:
            with get_db() as db:
                db.execute("""INSERT INTO worker_jobs(id,job_type,lender_id,payload,status,scheduled_for)
                    VALUES(?,?,?,?,?,?)""",
                    (job_id,job_type,lender_id,json.dumps(payload or {}),
                     'pending' if delay_seconds==0 else 'scheduled',scheduled))
            logger.info(f"Enqueued: {job_type} id={job_id}")
        except Exception as e:
            logger.error(f"Enqueue failed: {e}")
        return job_id

    def process_one(self):
        """Pick and process one pending job."""
        try:
            with get_db() as db:
                job=db.execute("""SELECT * FROM worker_jobs
                    WHERE status IN ('pending','retrying') AND datetime(scheduled_for)<=datetime('now')
                    ORDER BY created_at ASC LIMIT 1""").fetchone()
                if not job: return False
                job=dict(job)
                db.execute("UPDATE worker_jobs SET status='running',started_at=CURRENT_TIMESTAMP,attempts=attempts+1 WHERE id=?",(job['id'],))

            handler=self._handlers.get(job['job_type'])
            if not handler:
                with get_db() as db:
                    db.execute("UPDATE worker_jobs SET status='failed',error='No handler registered' WHERE id=?",(job['id'],))
                return True

            try:
                payload=json.loads(job.get('payload') or '{}')
                result=handler(job['lender_id'],payload)
                with get_db() as db:
                    db.execute("UPDATE worker_jobs SET status='completed',completed_at=CURRENT_TIMESTAMP,result=? WHERE id=?",
                               (json.dumps(result),job['id']))
                logger.info(f"Job done: {job['job_type']} id={job['id']}")
            except Exception as e:
                attempts=job.get('attempts',0)+1
                max_a=job.get('max_attempts',3)
                status='retrying' if attempts<max_a else 'failed'
                delay=min(300,60*attempts)
                next_try=(datetime.utcnow()+timedelta(seconds=delay)).isoformat()
                with get_db() as db:
                    db.execute("UPDATE worker_jobs SET status=?,error=?,scheduled_for=? WHERE id=?",
                               (status,str(e),next_try,job['id']))
                logger.error(f"Job failed: {job['job_type']} attempt {attempts}/{max_a}: {e}")
            return True
        except Exception as e:
            logger.error(f"Worker error: {e}")
            return False

    def start_background(self,poll_interval=5):
        """Start background worker thread."""
        if self._running: return
        self._running=True
        def _loop():
            logger.info("Worker thread started")
            while self._running:
                try:
                    processed=self.process_one()
                    if not processed: time.sleep(poll_interval)
                except Exception as e:
                    logger.error(f"Worker loop error: {e}")
                    time.sleep(poll_interval)
        self._thread=threading.Thread(target=_loop,daemon=True,name='kreditaai-worker')
        self._thread.start()

    def stop(self):
        self._running=False

    def get_stats(self):
        try:
            with get_db() as db:
                stats=db.execute("""SELECT status,COUNT(*) n FROM worker_jobs
                    WHERE created_at>datetime('now','-24 hours') GROUP BY status""").fetchall()
            return{s:n for s,n in stats}
        except: return{}


# ── JOB HANDLERS ──────────────────────────────────────────────────
def handle_bulk_score(lender_id,payload):
    """Score a batch of customers."""
    from backend.scoring_engine import ScoringEngine
    customer_ids=payload.get('customer_ids',[])
    results=[]
    with get_db() as db:
        engine=ScoringEngine(db)
        for cid in customer_ids[:500]:
            try:
                r=engine.score_customer(cid,lender_id,payload.get('purpose','personal'))
                results.append({'customer_id':cid,'score':r['score'],'status':'ok'})
            except Exception as e:
                results.append({'customer_id':cid,'status':'error','error':str(e)})
    return{'processed':len(results),'results':results}

def handle_generate_invoice(lender_id,payload):
    from billing.billing import invoice_engine
    inv=invoice_engine.generate(lender_id,payload.get('period'))
    return{'invoice_id':inv['id'],'total_ksh':inv['total_ksh']} if inv else{'error':'Could not generate invoice'}

def handle_retention_sweep(_lender_id,_payload):
    from compliance.dpa import retention_enforcer
    return retention_enforcer.enforce()

def handle_erasure_sweep(_lender_id,_payload):
    from compliance.dpa import erasure_engine
    n=erasure_engine.process_pending()
    return{'erased':n}

def handle_bias_audit(lender_id,_payload):
    from compliance.dpa import bias_auditor
    return bias_auditor.run_audit(lender_id)

def handle_crb_report(lender_id,_payload):
    from compliance.dpa import crb_reporter
    return crb_reporter.generate(lender_id)

def handle_send_email(_lender_id,payload):
    """Send email notification (SMTP)."""
    try:
        import smtplib,ssl
        from email.mime.text import MIMEText
        host=os.getenv('SMTP_HOST',''); user=os.getenv('SMTP_USER','')
        pw=os.getenv('SMTP_PASS',''); port=int(os.getenv('SMTP_PORT',587))
        if not all([host,user,pw]):
            logger.info(f"Email skipped (SMTP not configured): to={payload.get('to')} subject={payload.get('subject')}")
            return{'status':'skipped','reason':'SMTP not configured'}
        msg=MIMEText(payload.get('body',''),'html')
        msg['Subject']=payload.get('subject','KreditaAI Notification')
        msg['From']=f"KreditaAI <{user}>"; msg['To']=payload.get('to','')
        ctx=ssl.create_default_context()
        with smtplib.SMTP(host,port) as s:
            s.ehlo(); s.starttls(context=ctx); s.login(user,pw); s.sendmail(user,[payload.get('to','')],msg.as_string())
        return{'status':'sent','to':payload.get('to')}
    except Exception as e:
        logger.error(f"Email failed: {e}")
        raise

def handle_send_sms(_lender_id,payload):
    """Send SMS via Africa's Talking."""
    at_key=os.getenv('AT_API_KEY',''); at_user=os.getenv('AT_USERNAME','sandbox')
    if not at_key:
        logger.info(f"SMS skipped (AT not configured): to={payload.get('phone')}")
        return{'status':'skipped','reason':'Africa\'s Talking not configured'}
    try:
        import urllib.request,urllib.parse
        data=urllib.parse.urlencode({'username':at_user,'to':payload.get('phone',''),
                                     'message':payload.get('message',''),'from':payload.get('sender_id','KreditaAI')}).encode()
        req=urllib.request.Request('https://api.africastalking.com/version1/messaging',data=data,
            headers={'apiKey':at_key,'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'})
        with urllib.request.urlopen(req,timeout=10) as r:
            result=json.loads(r.read())
        return{'status':'sent','response':result}
    except Exception as e:
        logger.error(f"SMS failed: {e}"); raise

def handle_health_snapshot(_lender_id,_payload):
    """Record a system health snapshot."""
    import time
    t0=time.time()
    try:
        with get_db() as db:
            db.execute("SELECT 1"); ok=True
        latency=round((time.time()-t0)*1000)
        with get_db() as db:
            lenders=db.execute("SELECT COUNT(*) FROM lenders WHERE is_active=1").fetchone()[0]
            today_scores=db.execute("SELECT COUNT(*) FROM credit_scores WHERE created_at>=date('now')").fetchone()[0]
            queue=db.execute("SELECT COUNT(*) FROM worker_jobs WHERE status='pending'").fetchone()[0]
            db.execute("INSERT INTO health_snapshots(id,db_ok,api_latency_ms,queue_depth,active_lenders,scores_today) VALUES(?,?,?,?,?,?)",
                       (str(uuid.uuid4()),1,latency,queue,lenders,today_scores))
        return{'db_ok':True,'latency_ms':latency,'queue':queue,'lenders':lenders,'scores_today':today_scores}
    except Exception as e:
        return{'db_ok':False,'error':str(e)}


# ── MODULE SINGLETON ──────────────────────────────────────────────
queue=JobQueue()
queue.register('bulk_score',      handle_bulk_score)
queue.register('generate_invoice',handle_generate_invoice)
queue.register('retention_sweep', handle_retention_sweep)
queue.register('erasure_sweep',   handle_erasure_sweep)
queue.register('bias_audit',      handle_bias_audit)
queue.register('crb_report',      handle_crb_report)
queue.register('send_email',      handle_send_email)
queue.register('send_sms',        handle_send_sms)
queue.register('health_snapshot', handle_health_snapshot)
