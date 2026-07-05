"""KreditaAI SaaS — Billing: Plans, usage metering, invoices, M-Pesa STK, KYB onboarding."""
import os,sys,json,uuid,logging,hashlib
from datetime import datetime,timedelta,date
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.parent))
from database.db import get_db
logger=logging.getLogger('kreditaai.billing')

PLANS={
    'starter':    {'name':'Starter','monthly_ksh':15000,'score_limit':500,'api_limit':1000,'users':3,
                   'overage_ksh':30,'features':['scoring','sms_parse','csv_upload','basic_insights']},
    'growth':     {'name':'Growth','monthly_ksh':45000,'score_limit':2000,'api_limit':10000,'users':10,
                   'overage_ksh':22,'features':['scoring','sms_parse','csv_upload','pdf_upload','insights',
                   'webhooks','api_keys','education','portfolio_analytics']},
    'enterprise': {'name':'Enterprise','monthly_ksh':0,'score_limit':-1,'api_limit':-1,'users':-1,
                   'overage_ksh':0,'features':['all'],'custom':True},
}
TRIAL_DAYS=14

class UsageMeter:
    def _period(self): return date.today().strftime('%Y-%m')

    def get_current(self,lender_id):
        p=self._period()
        with get_db() as db:
            row=db.execute("SELECT * FROM billing_usage WHERE lender_id=? AND period=?",(lender_id,p)).fetchone()
            if not row:
                db.execute("INSERT OR IGNORE INTO billing_usage(id,lender_id,period,scores_used,api_calls_used) VALUES(?,?,?,0,0)",
                           (str(uuid.uuid4()),lender_id,p))
                row=db.execute("SELECT * FROM billing_usage WHERE lender_id=? AND period=?",(lender_id,p)).fetchone()
            return dict(row) if row else {}

    def get_plan(self,lender_id):
        with get_db() as db:
            sub=db.execute("SELECT plan FROM lender_subscriptions WHERE lender_id=? AND status IN ('active','trialing') ORDER BY started_at DESC LIMIT 1",(lender_id,)).fetchone()
        return PLANS.get(dict(sub)['plan'] if sub else 'starter',PLANS['starter']), dict(sub)['plan'] if sub else 'starter'

    def record_score(self,lender_id):
        p=self._period(); plan,plan_name=self.get_plan(lender_id)
        usage=self.get_current(lender_id); used=usage.get('scores_used',0); limit=plan['score_limit']
        with get_db() as db:
            if limit==-1:
                db.execute("UPDATE billing_usage SET scores_used=scores_used+1 WHERE lender_id=? AND period=?",(lender_id,p))
                return True,{'used':used+1,'limit':'unlimited','plan':plan_name}
            if used>=limit:
                ov=plan.get('overage_ksh',0)
                if ov>0:
                    db.execute("UPDATE billing_usage SET scores_used=scores_used+1,overage_charges_ksh=COALESCE(overage_charges_ksh,0)+? WHERE lender_id=? AND period=?",(ov,lender_id,p))
                    return True,{'used':used+1,'limit':limit,'overage':True,'overage_ksh':ov,'plan':plan_name}
                return False,{'used':used,'limit':limit,'error':'Monthly score limit reached. Upgrade your plan.','upgrade_url':'/billing/upgrade'}
            db.execute("UPDATE billing_usage SET scores_used=scores_used+1 WHERE lender_id=? AND period=?",(lender_id,p))
            return True,{'used':used+1,'limit':limit,'pct':round((used+1)/limit*100,1),'plan':plan_name}

    def record_api_call(self,lender_id):
        p=self._period()
        with get_db() as db:
            db.execute("UPDATE billing_usage SET api_calls_used=api_calls_used+1 WHERE lender_id=? AND period=?",(lender_id,p))

    def get_summary(self,lender_id):
        plan,plan_name=self.get_plan(lender_id); usage=self.get_current(lender_id)
        used=usage.get('scores_used',0); limit=plan['score_limit']
        return {'period':self._period(),'plan':plan_name,'plan_details':plan,
                'scores_used':used,'scores_limit':limit,'scores_pct':round(used/limit*100,1) if limit>0 else 0,
                'api_calls':usage.get('api_calls_used',0),'overage_ksh':usage.get('overage_charges_ksh',0) or 0}

class InvoiceEngine:
    def generate(self,lender_id,period=None):
        period=period or date.today().replace(day=1).strftime('%Y-%m')
        meter=UsageMeter(); usage=meter.get_current(lender_id)
        with get_db() as db:
            lender=db.execute("SELECT * FROM lenders WHERE id=?",(lender_id,)).fetchone()
            sub=db.execute("SELECT * FROM lender_subscriptions WHERE lender_id=? AND status IN ('active','trialing')",(lender_id,)).fetchone()
        if not lender or not sub: return None
        plan=PLANS.get(dict(sub)['plan'],PLANS['starter'])
        base=plan['monthly_ksh']; ov=usage.get('overage_charges_ksh',0) or 0
        crb=(usage.get('crb_queries',0) or 0)*45; subtotal=base+ov+crb
        vat=round(subtotal*0.16,2); total=subtotal+vat
        inv_id=f"INV-{period}-{lender_id[:8].upper()}"
        invoice={'id':inv_id,'lender_id':lender_id,'lender_name':dict(lender)['name'],'period':period,
                 'plan':dict(sub)['plan'],'line_items':[
                     {'desc':f"{plan['name']} Plan — {period}",'ksh':base},
                     {'desc':'Overage scores','ksh':ov},
                     {'desc':f"CRB queries ({usage.get('crb_queries',0)} × KSh 45)",'ksh':crb}],
                 'subtotal_ksh':subtotal,'vat_16pct_ksh':vat,'total_ksh':total,
                 'due_date':(date.today()+timedelta(days=30)).isoformat(),'status':'pending',
                 'generated_at':datetime.utcnow().isoformat()}
        with get_db() as db:
            db.execute("INSERT OR REPLACE INTO invoices(id,lender_id,period,plan,total_ksh,vat_ksh,status,payload,due_date) VALUES(?,?,?,?,?,?,?,?,?)",
                       (inv_id,lender_id,period,dict(sub)['plan'],total,vat,'pending',json.dumps(invoice),invoice['due_date']))
        return invoice

class MpesaSTK:
    def __init__(self):
        self.key=os.getenv('MPESA_CONSUMER_KEY',''); self.secret=os.getenv('MPESA_CONSUMER_SECRET','')
        self.shortcode=os.getenv('MPESA_SHORTCODE',''); self.passkey=os.getenv('MPESA_PASSKEY','')
        self.base=os.getenv('MPESA_BASE_URL','https://sandbox.safaricom.co.ke')
        self.cb=os.getenv('APP_URL','https://api.kreditaai.co.ke')+'/api/v3/callbacks/mpesa/payment'

    def is_configured(self): return all([self.key,self.secret,self.shortcode,self.passkey])

    def push(self,phone,amount_ksh,invoice_id,desc="KreditaAI Subscription"):
        if not self.is_configured():
            return{'status':'not_configured','message':'Set MPESA_CONSUMER_KEY/SECRET/SHORTCODE/PASSKEY'}
        try:
            import urllib.request,base64 as b64
            creds=b64.b64encode(f"{self.key}:{self.secret}".encode()).decode()
            req=urllib.request.Request(f"{self.base}/oauth/v1/generate?grant_type=client_credentials",headers={'Authorization':f'Basic {creds}'})
            token=json.loads(urllib.request.urlopen(req,timeout=10).read())['access_token']
            ts=datetime.now().strftime('%Y%m%d%H%M%S')
            pwd=b64.b64encode(f"{self.shortcode}{self.passkey}{ts}".encode()).decode()
            ph=phone.replace('+','').replace(' ','')
            if ph.startswith('0'): ph='254'+ph[1:]
            payload=json.dumps({'BusinessShortCode':self.shortcode,'Password':pwd,'Timestamp':ts,
                'TransactionType':'CustomerPayBillOnline','Amount':int(amount_ksh),
                'PartyA':ph,'PartyB':self.shortcode,'PhoneNumber':ph,
                'CallBackURL':self.cb,'AccountReference':invoice_id,'TransactionDesc':desc}).encode()
            req=urllib.request.Request(f"{self.base}/mpesa/stkpush/v1/processrequest",data=payload,
                headers={'Authorization':f'Bearer {token}','Content-Type':'application/json'})
            result=json.loads(urllib.request.urlopen(req,timeout=15).read())
            return{'status':'sent','checkout_id':result.get('CheckoutRequestID'),'raw':result}
        except Exception as e:
            return{'status':'error','message':str(e)}

    def handle_callback(self,payload):
        try:
            stk=payload.get('Body',{}).get('stkCallback',{})
            code=stk.get('ResultCode',-1)
            meta=stk.get('CallbackMetadata',{}).get('Item',[])
            ref=next((i['Value'] for i in meta if i.get('Name')=='MpesaReceiptNumber'),'')
            acc=next((i['Value'] for i in meta if i.get('Name')=='AccountReference'),'')
            with get_db() as db:
                if code==0:
                    db.execute("UPDATE invoices SET status='paid',mpesa_ref=?,paid_at=CURRENT_TIMESTAMP WHERE id=?",(ref,acc))
                else:
                    db.execute("UPDATE invoices SET status='failed',failure_reason=? WHERE id=?",(stk.get('ResultDesc','Failed'),acc))
            return{'status':'processed','code':code}
        except Exception as e:
            return{'status':'error','message':str(e)}

class KYBEngine:
    REQUIRED_DOCS=['certificate_of_incorporation','cr12_directors','kra_pin_certificate',
                   'cbk_license_or_exemption','audited_accounts']

    def submit(self,lender_id,data):
        with get_db() as db:
            app_id=str(uuid.uuid4())
            db.execute("INSERT INTO kyb_applications(id,lender_id,status,institution_type,registration_number,kra_pin,cbk_license,contact_name,contact_email,contact_phone,submitted_at,payload) VALUES(?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,?)",
                       (app_id,lender_id,'submitted',data.get('institution_type'),data.get('registration_number'),
                        data.get('kra_pin'),data.get('cbk_license'),data.get('contact_name'),
                        data.get('contact_email'),data.get('contact_phone'),json.dumps(data)))
        return{'application_id':app_id,'status':'submitted','required_documents':self.REQUIRED_DOCS,
               'message':'KYB under review. Typical turnaround: 2–3 business days.'}

    def get_status(self,lender_id):
        with get_db() as db:
            row=db.execute("SELECT * FROM kyb_applications WHERE lender_id=? ORDER BY submitted_at DESC LIMIT 1",(lender_id,)).fetchone()
        if not row: return{'status':'not_submitted','required_documents':self.REQUIRED_DOCS}
        r=dict(row)
        return{'application_id':r['id'],'status':r['status'],'submitted_at':r['submitted_at'],
               'reviewed_at':r.get('reviewed_at'),'notes':r.get('review_notes')}

    def approve(self,lender_id,reviewer_id,plan='starter',notes=''):
        with get_db() as db:
            db.execute("UPDATE kyb_applications SET status='approved',reviewed_at=CURRENT_TIMESTAMP,review_notes=?,reviewed_by=? WHERE lender_id=?",
                       (notes,reviewer_id,lender_id))
            db.execute("UPDATE lenders SET is_verified=1 WHERE id=?",(lender_id,))
            sub_id=str(uuid.uuid4())
            trial_end=(date.today()+timedelta(days=TRIAL_DAYS)).isoformat()
            db.execute("INSERT OR REPLACE INTO lender_subscriptions(id,lender_id,plan,status,started_at,trial_ends,next_billing) VALUES(?,?,?,'trialing',CURRENT_TIMESTAMP,?,?)",
                       (sub_id,lender_id,plan,trial_end,trial_end))
            db.execute("INSERT OR IGNORE INTO onboarding_progress(lender_id,kyb_done,updated_at) VALUES(?,1,CURRENT_TIMESTAMP)",(lender_id,))
            db.execute("UPDATE onboarding_progress SET kyb_done=1,plan_chosen=1,updated_at=CURRENT_TIMESTAMP WHERE lender_id=?",(lender_id,))
        logger.info(f"Lender approved: {lender_id} on {plan}")
        return{'status':'approved','plan':plan,'trial_ends':trial_end,'subscription_id':sub_id}

# Singletons
usage_meter=UsageMeter(); invoice_engine=InvoiceEngine(); mpesa_stk=MpesaSTK(); kyb_engine=KYBEngine()
