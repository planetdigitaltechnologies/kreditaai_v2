"""KreditaAI SaaS — Kenya DPA 2019 + CBK Compliance: consent, erasure, retention, CRB reporting, DPIA, bias audit."""
import os,sys,json,uuid,logging,hashlib,re
from datetime import datetime,timedelta,date
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.parent))
from database.db import get_db
logger=logging.getLogger('kreditaai.compliance')

RETENTION_DAYS=int(os.getenv('DATA_RETENTION_DAYS',730))
CONSENT_VER=os.getenv('CONSENT_VERSION','1.3')

class ConsentManager:
    """Kenya DPA 2019 consent lifecycle — explicit, documented, withdrawable."""
    def record(self,customer_id,lender_id,data_types,channel,ip,ua=''):
        with get_db() as db:
            cid=str(uuid.uuid4())
            db.execute("INSERT INTO consent_records(id,customer_id,lender_id,consent_version,data_types_json,channel,ip_address,user_agent,is_active,consented_at) VALUES(?,?,?,?,?,?,?,?,1,CURRENT_TIMESTAMP)",
                       (cid,customer_id,lender_id,CONSENT_VER,json.dumps(data_types),channel,ip,ua[:500]))
            db.execute("UPDATE customers SET consent_given=1,consent_timestamp=CURRENT_TIMESTAMP,consent_ip=? WHERE id=?",(ip,customer_id))
        return{'consent_id':cid,'version':CONSENT_VER,'data_types':data_types}

    def withdraw(self,customer_id,lender_id,reason=''):
        with get_db() as db:
            db.execute("UPDATE consent_records SET is_active=0,withdrawn_at=CURRENT_TIMESTAMP,withdrawal_reason=? WHERE customer_id=? AND lender_id=? AND is_active=1",(reason,customer_id,lender_id))
            db.execute("UPDATE customers SET consent_given=0 WHERE id=? AND lender_id=?",(customer_id,lender_id))
            db.execute("INSERT INTO erasure_requests(id,customer_id,lender_id,trigger,requested_at,scheduled_for,status) VALUES(?,?,?,'consent_withdrawn',CURRENT_TIMESTAMP,date('now','+30 days'),'pending')",
                       (str(uuid.uuid4()),customer_id,lender_id))
        return{'status':'withdrawn','erasure_scheduled':True,'deadline':(date.today()+timedelta(days=30)).isoformat(),
               'message':'Data will be erased within 30 days per Kenya DPA 2019'}

    def status(self,customer_id,lender_id):
        with get_db() as db:
            row=db.execute("SELECT * FROM consent_records WHERE customer_id=? AND lender_id=? AND is_active=1 ORDER BY consented_at DESC LIMIT 1",(customer_id,lender_id)).fetchone()
        if not row: return{'consented':False}
        r=dict(row)
        return{'consented':True,'consent_id':r['id'],'version':r['consent_version'],
               'data_types':json.loads(r.get('data_types_json') or '[]'),'channel':r['channel'],'consented_at':r['consented_at']}

class ErasureEngine:
    """DPA 2019 s.38 — right to erasure within 30 days."""
    def request(self,customer_id,lender_id,requester_id=''):
        with get_db() as db:
            rid=str(uuid.uuid4())
            db.execute("INSERT INTO erasure_requests(id,customer_id,lender_id,trigger,requester_id,requested_at,scheduled_for,status) VALUES(?,?,?,'subject_request',?,CURRENT_TIMESTAMP,date('now','+30 days'),'pending')",
                       (rid,customer_id,lender_id,requester_id))
            db.execute("UPDATE customers SET data_deletion_requested=1 WHERE id=?",(customer_id,))
        return{'request_id':rid,'status':'pending','deadline':(date.today()+timedelta(days=30)).isoformat(),
               'message':'Erasure will be completed within 30 days per Kenya DPA 2019 s.38'}

    def execute(self,customer_id,lender_id,request_id):
        anon=f"ERASED_{hashlib.sha256(customer_id.encode()).hexdigest()[:8]}"
        with get_db() as db:
            db.execute("UPDATE customers SET full_name=?,phone='07XXXXXXXX',national_id='ERASED',dob=NULL,employer_name=NULL,consent_given=0,consent_ip=NULL WHERE id=? AND lender_id=?",(anon,customer_id,lender_id))
            db.execute("DELETE FROM sms_messages WHERE customer_id=? AND lender_id=?",(customer_id,lender_id))
            db.execute("UPDATE transactions SET description='ERASED',counterparty=NULL,reference=NULL WHERE customer_id=? AND lender_id=?",(customer_id,lender_id))
            docs=db.execute("SELECT file_path FROM documents WHERE customer_id=? AND lender_id=?",(customer_id,lender_id)).fetchall()
            for d in docs:
                try:
                    fp=dict(d)['file_path']
                    if os.path.exists(fp): os.remove(fp)
                except: pass
            db.execute("DELETE FROM documents WHERE customer_id=? AND lender_id=?",(customer_id,lender_id))
            db.execute("UPDATE erasure_requests SET status='completed',completed_at=CURRENT_TIMESTAMP WHERE id=?",(request_id,))
        logger.info(f"Erasure complete: customer={customer_id}")
        return{'status':'completed','request_id':request_id,'completed_at':datetime.utcnow().isoformat()}

    def process_pending(self):
        with get_db() as db:
            overdue=db.execute("SELECT * FROM erasure_requests WHERE status='pending' AND scheduled_for<=date('now')").fetchall()
        n=0
        for r in overdue:
            r=dict(r); self.execute(r['customer_id'],r['lender_id'],r['id']); n+=1
        if n: logger.info(f"Processed {n} erasure requests")
        return n

class RetentionEnforcer:
    """Enforce 2-year data retention limit (Kenya DPA 2019)."""
    def enforce(self):
        cutoff=(datetime.utcnow()-timedelta(days=RETENTION_DAYS)).strftime('%Y-%m-%d')
        deleted={}
        with get_db() as db:
            n=db.execute(f"SELECT COUNT(*) FROM sms_messages WHERE sms_timestamp<'{cutoff}'").fetchone()[0]
            if n: db.execute(f"DELETE FROM sms_messages WHERE sms_timestamp<'{cutoff}'"); deleted['sms']=n
            n=db.execute(f"SELECT COUNT(*) FROM credit_scores WHERE created_at<'{cutoff}'").fetchone()[0]
            if n: db.execute(f"UPDATE credit_scores SET ai_insight=NULL,ai_strategy=NULL WHERE created_at<'{cutoff}'"); deleted['scores_anonymised']=n
        if deleted: logger.info(f"Retention: {deleted}")
        return deleted

class CRBReporter:
    """CBK requirement: report defaults >90 DPD to all licensed CRBs."""
    def get_reportable(self,lender_id):
        with get_db() as db:
            rows=db.execute("""
                SELECT la.*,c.full_name,c.national_id,c.phone FROM loan_applications la
                JOIN customers c ON c.id=la.customer_id
                WHERE la.lender_id=? AND la.status='disbursed'
                AND EXISTS(SELECT 1 FROM repayments r WHERE r.loan_id=la.id AND r.status='missed' AND CAST(r.days_past_due AS INTEGER)>=90)
            """,(lender_id,)).fetchall()
        return[dict(r) for r in rows]

    def generate(self,lender_id):
        defaults=self.get_reportable(lender_id)
        if not defaults: return{'status':'no_reportable_defaults','count':0}
        with get_db() as db:
            lender=dict(db.execute("SELECT * FROM lenders WHERE id=?",(lender_id,)).fetchone())
        report_id=str(uuid.uuid4())
        report={'report_id':report_id,'lender_id':lender_id,'lender_name':lender['name'],
                'cbk_license':lender.get('cbk_license'),'report_date':date.today().isoformat(),
                'records':[{'national_id':d.get('national_id'),'full_name':d.get('full_name'),
                            'phone':d.get('phone'),'loan_id':d['id'],'amount_ksh':d['amount_ksh'],
                            'days_past_due':90,'outstanding_ksh':d['amount_ksh']} for d in defaults]}
        with get_db() as db:
            db.execute("INSERT INTO crb_reports(id,lender_id,report_date,record_count,status,payload) VALUES(?,?,?,?,?,?)",
                       (report_id,lender_id,date.today().isoformat(),len(defaults),'generated',json.dumps(report)))
        return{'status':'generated','report_id':report_id,'count':len(defaults),
               'message':'Submit to TransUnion, Metropol, Creditinfo within 30 days (CBK requirement)'}

class BiasAuditor:
    """Regular AI scoring bias audit — required for CBK AI governance compliance."""
    DIMENSIONS=['gender','county','employment_status']

    def run_audit(self,lender_id):
        results=[]; flagged=[]
        with get_db() as db:
            for dim in self.DIMENSIONS:
                rows=db.execute(f"""
                    SELECT c.{dim} as grp, AVG(cs.score) as avg_score, COUNT(*) as n,
                    AVG(CASE WHEN cs.max_loan_ksh>0 THEN 1.0 ELSE 0.0 END) as approval_rate
                    FROM credit_scores cs JOIN customers c ON c.id=cs.customer_id
                    WHERE cs.lender_id=? AND c.{dim} IS NOT NULL
                    GROUP BY c.{dim} HAVING n>=10
                """,(lender_id,)).fetchall()
                if len(rows)<2: continue
                rows=[dict(r) for r in rows]; scores=[r['avg_score'] for r in rows]
                gap=max(scores)-min(scores)
                within=gap<50  # threshold: 50-point max score gap between demographic groups
                results.append({'dimension':dim,'groups':rows,'score_gap':round(gap,1),'within_threshold':within})
                if not within: flagged.append({'dimension':dim,'gap':gap,'groups':[r['grp'] for r in rows]})
                # Save to DB
                for i,r in enumerate(rows):
                    for j,r2 in enumerate(rows):
                        if i>=j: continue
                        db.execute("INSERT INTO bias_audits(id,lender_id,audit_date,dimension,group_a,group_b,score_gap,within_threshold) VALUES(?,?,?,?,?,?,?,?)",
                                   (str(uuid.uuid4()),lender_id,date.today().isoformat(),dim,r['grp'],r2['grp'],abs(r['avg_score']-r2['avg_score']),abs(r['avg_score']-r2['avg_score'])<50))
        return{'audit_date':date.today().isoformat(),'dimensions_checked':len(results),'results':results,
               'flagged_issues':flagged,'passed':len(flagged)==0,
               'message':'No bias detected' if not flagged else f"Bias detected in: {[f['dimension'] for f in flagged]} — review scoring weights"}

class DPIATracker:
    """Track Data Protection Impact Assessment completion (DPA 2019 s.41)."""
    ITEMS=[
        {'id':'dpia_01','title':'Data mapping & inventory','section':'DPA s.25','required':True},
        {'id':'dpia_02','title':'Necessity & proportionality assessment','section':'DPA s.26','required':True},
        {'id':'dpia_03','title':'Risk identification & mitigation','section':'DPA s.41','required':True},
        {'id':'dpia_04','title':'DPO appointment & ODPC registration','section':'DPA s.24','required':True},
        {'id':'dpia_05','title':'AI model bias audit','section':'CBK AI Guidelines','required':True},
        {'id':'dpia_06','title':'Cross-border data transfer assessment','section':'DPA s.48','required':False},
        {'id':'dpia_07','title':'Consent mechanism review','section':'DPA s.32','required':True},
        {'id':'dpia_08','title':'Data breach response plan','section':'DPA s.43','required':True},
        {'id':'dpia_09','title':'CBK Digital Credit Provider licence','section':'CBK DCP Reg 2022','required':True},
        {'id':'dpia_10','title':'CRB access agreement (TransUnion/Metropol)','section':'CBK Reg','required':True},
    ]
    def status(self):
        with get_db() as db:
            done=db.execute("SELECT requirement_id FROM dpia_completions").fetchall()
        done_ids={r[0] for r in done}
        items=[{**i,'completed':i['id'] in done_ids} for i in self.ITEMS]
        req=[i for i in self.ITEMS if i['required']]; done_req=[i for i in items if i['completed'] and i['required']]
        return{'items':items,'total_required':len(req),'completed':len(done_req),
               'pct':round(len(done_req)/len(req)*100),'launch_ready':len(done_req)==len(req)}

    def mark_complete(self,item_id,completed_by='',notes=''):
        with get_db() as db:
            db.execute("INSERT OR REPLACE INTO dpia_completions(requirement_id,completed_by,notes,completed_at) VALUES(?,?,?,CURRENT_TIMESTAMP)",
                       (item_id,completed_by,notes))
        return{'item_id':item_id,'status':'completed'}

# Singletons
consent_manager=ConsentManager(); erasure_engine=ErasureEngine()
retention_enforcer=RetentionEnforcer(); crb_reporter=CRBReporter()
bias_auditor=BiasAuditor(); dpia_tracker=DPIATracker()
