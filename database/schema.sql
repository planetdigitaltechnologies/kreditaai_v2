-- ============================================================
-- KreditaAI v2 — Production PostgreSQL Schema
-- Compatible: PostgreSQL 14+ | SQLite 3.35+ (dev mode)
-- Kenya Data Protection Act 2019 compliant
-- CBK Digital Credit Provider Regulations 2022 compliant
-- ============================================================

-- Extensions (PostgreSQL only)
-- CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
-- CREATE EXTENSION IF NOT EXISTS "pgcrypto";
-- CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- ── LENDERS ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS lenders (
    id                  TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    name                TEXT NOT NULL,
    institution_type    TEXT NOT NULL CHECK(institution_type IN ('bank','microfinance','sacco','fintech','ngo','other')),
    cbk_license         TEXT,
    email               TEXT NOT NULL UNIQUE,
    phone               TEXT,
    county              TEXT DEFAULT 'Nairobi',
    country             TEXT DEFAULT 'KE',
    website             TEXT,
    risk_appetite       TEXT DEFAULT 'moderate' CHECK(risk_appetite IN ('conservative','moderate','aggressive')),
    min_score_threshold INTEGER DEFAULT 500,
    max_loan_limit_ksh  INTEGER DEFAULT 5000000,
    is_active           BOOLEAN DEFAULT 1,
    is_verified         BOOLEAN DEFAULT 0,
    created_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── LENDER USERS ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS lender_users (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT NOT NULL REFERENCES lenders(id) ON DELETE CASCADE,
    full_name       TEXT NOT NULL,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT DEFAULT 'analyst' CHECK(role IN ('admin','manager','analyst','readonly')),
    is_active       BOOLEAN DEFAULT 1,
    last_login      DATETIME,
    mfa_secret      TEXT,
    mfa_enabled     BOOLEAN DEFAULT 0,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── API KEYS ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS api_keys (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT NOT NULL REFERENCES lenders(id) ON DELETE CASCADE,
    key_hash        TEXT NOT NULL UNIQUE,
    key_prefix      TEXT NOT NULL,
    label           TEXT DEFAULT 'Default',
    environment     TEXT DEFAULT 'production' CHECK(environment IN ('production','test')),
    scopes          TEXT DEFAULT '["score","read"]',
    rate_limit      INTEGER DEFAULT 1000,
    is_active       BOOLEAN DEFAULT 1,
    last_used       DATETIME,
    expires_at      DATETIME,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── CUSTOMERS ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS customers (
    id                  TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id           TEXT NOT NULL REFERENCES lenders(id),
    external_id         TEXT,
    full_name           TEXT NOT NULL,
    phone               TEXT NOT NULL,
    national_id         TEXT,
    dob                 DATE,
    gender              TEXT CHECK(gender IN ('male','female','other','prefer_not_to_say')),
    county              TEXT,
    sub_county          TEXT,
    ward                TEXT,
    employment_status   TEXT CHECK(employment_status IN ('employed_formal','self_employed','casual','farmer','unemployed','student','other')),
    employer_name       TEXT,
    monthly_income_ksh  INTEGER,
    consent_given       BOOLEAN DEFAULT 0,
    consent_timestamp   DATETIME,
    consent_ip          TEXT,
    data_deletion_requested BOOLEAN DEFAULT 0,
    is_blacklisted      BOOLEAN DEFAULT 0,
    blacklist_reason    TEXT,
    created_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(lender_id, phone)
);

-- ── CREDIT SCORES ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS credit_scores (
    id                      TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    customer_id             TEXT NOT NULL REFERENCES customers(id),
    lender_id               TEXT NOT NULL REFERENCES lenders(id),
    score                   INTEGER NOT NULL CHECK(score BETWEEN 300 AND 850),
    grade                   TEXT NOT NULL CHECK(grade IN ('A','B','C','D','E')),
    label                   TEXT NOT NULL,
    percentile              INTEGER,

    -- Factor breakdown (each 0-100)
    factor_cashflow         REAL DEFAULT 0,
    factor_repayment        REAL DEFAULT 0,
    factor_income_stability REAL DEFAULT 0,
    factor_debt_ratio       REAL DEFAULT 0,
    factor_network          REAL DEFAULT 0,
    factor_data_completeness REAL DEFAULT 0,
    factor_utility_payments REAL DEFAULT 0,
    factor_sacco_history    REAL DEFAULT 0,

    -- Loan recommendation
    max_loan_ksh            INTEGER,
    recommended_loan_ksh    INTEGER,
    recommended_rate_min    REAL,
    recommended_rate_max    REAL,
    recommended_tenor_min   INTEGER,
    recommended_tenor_max   INTEGER,
    best_repayment_day      INTEGER,
    safe_monthly_repay_ksh  INTEGER,

    -- Risk signals
    risk_flags              TEXT DEFAULT '[]',
    over_indebted           BOOLEAN DEFAULT 0,
    active_loan_count       INTEGER DEFAULT 0,
    food_insecurity_risk    BOOLEAN DEFAULT 0,

    -- AI insights
    ai_insight              TEXT,
    ai_strategy             TEXT,
    ai_warning              TEXT,

    -- Data sources used
    sources_used            TEXT DEFAULT '[]',
    data_freshness_days     INTEGER DEFAULT 0,
    confidence_pct          INTEGER DEFAULT 0,

    -- Metadata
    scored_by               TEXT DEFAULT 'ai_engine_v2',
    manual_override         BOOLEAN DEFAULT 0,
    override_reason         TEXT,
    override_by             TEXT,
    latency_ms              INTEGER,
    version                 TEXT DEFAULT '2.0',
    expires_at              DATETIME,
    created_at              DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── TRANSACTIONS (Raw financial data) ────────────────────────
CREATE TABLE IF NOT EXISTS transactions (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    customer_id     TEXT NOT NULL REFERENCES customers(id),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    source          TEXT NOT NULL CHECK(source IN ('mpesa','airtel','equity','kcb','coop','absa','stanbic','ncba','family','sacco','paypal','payoneer','sms_parsed','manual','api')),
    txn_type        TEXT NOT NULL CHECK(txn_type IN ('credit','debit','loan_disbursement','loan_repayment','utility','airtime','transfer','paybill','buygoods','atm','interest')),
    amount_ksh      REAL NOT NULL,
    balance_ksh     REAL,
    description     TEXT,
    reference       TEXT,
    counterparty    TEXT,
    category        TEXT,
    txn_date        DATETIME NOT NULL,
    month_year      TEXT,
    is_recurring    BOOLEAN DEFAULT 0,
    imported_at     DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── DOCUMENTS (Uploaded statements) ──────────────────────────
CREATE TABLE IF NOT EXISTS documents (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    customer_id     TEXT NOT NULL REFERENCES customers(id),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    doc_type        TEXT NOT NULL CHECK(doc_type IN ('bank_statement','mpesa_statement','airtel_statement','sacco_statement','payslip','paypal_export','kra_pin','business_permit','title_deed','id_copy','other')),
    filename        TEXT NOT NULL,
    file_path       TEXT NOT NULL,
    file_size_kb    INTEGER,
    mime_type       TEXT,
    parse_status    TEXT DEFAULT 'pending' CHECK(parse_status IN ('pending','processing','success','failed')),
    parse_error     TEXT,
    txn_count       INTEGER DEFAULT 0,
    date_from       DATE,
    date_to         DATE,
    source_bank     TEXT,
    uploaded_by     TEXT REFERENCES lender_users(id),
    processed_at    DATETIME,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── SMS MESSAGES ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS sms_messages (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    customer_id     TEXT NOT NULL REFERENCES customers(id),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    sender          TEXT NOT NULL,
    body            TEXT NOT NULL,
    sms_type        TEXT CHECK(sms_type IN ('mpesa_credit','mpesa_debit','mpesa_paybill','mpesa_buygoods','airtel_credit','airtel_debit','bank_alert','loan_alert','utility','promotional','unknown')),
    amount_ksh      REAL,
    balance_ksh     REAL,
    reference       TEXT,
    counterparty    TEXT,
    sms_timestamp   DATETIME,
    parsed          BOOLEAN DEFAULT 0,
    parse_confidence REAL DEFAULT 0,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── LOAN APPLICATIONS ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS loan_applications (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    customer_id     TEXT NOT NULL REFERENCES customers(id),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    score_id        TEXT REFERENCES credit_scores(id),
    amount_ksh      INTEGER NOT NULL,
    tenor_months    INTEGER NOT NULL,
    purpose         TEXT CHECK(purpose IN ('school_fees','business_stock','medical','rent','agriculture','equipment','personal','consumption','emergency','other')),
    interest_rate   REAL,
    status          TEXT DEFAULT 'pending' CHECK(status IN ('pending','under_review','approved','rejected','disbursed','repaid','defaulted','written_off')),
    rejection_reason TEXT,
    approved_by     TEXT REFERENCES lender_users(id),
    approved_at     DATETIME,
    disbursed_at    DATETIME,
    repayment_start DATE,
    repayment_end   DATE,
    best_repay_day  INTEGER,
    notes           TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── REPAYMENTS ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS repayments (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    loan_id         TEXT NOT NULL REFERENCES loan_applications(id),
    customer_id     TEXT NOT NULL REFERENCES customers(id),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    amount_ksh      REAL NOT NULL,
    principal_ksh   REAL,
    interest_ksh    REAL,
    penalty_ksh     REAL DEFAULT 0,
    due_date        DATE,
    paid_date       DATE,
    days_past_due   INTEGER DEFAULT 0,
    status          TEXT DEFAULT 'pending' CHECK(status IN ('pending','paid','late','missed','waived')),
    payment_method  TEXT CHECK(payment_method IN ('mpesa','bank','cash','airtel','other')),
    mpesa_ref       TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── DATA SOURCE CONNECTIONS ────────────────────────────────────
CREATE TABLE IF NOT EXISTS data_source_connections (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    source_name     TEXT NOT NULL,
    source_type     TEXT CHECK(source_type IN ('live_api','file_upload','sms','crb','manual')),
    status          TEXT DEFAULT 'pending' CHECK(status IN ('live','pending','failed','disabled','negotiating')),
    api_endpoint    TEXT,
    api_key_enc     TEXT,
    last_sync       DATETIME,
    sync_count      INTEGER DEFAULT 0,
    error_count     INTEGER DEFAULT 0,
    avg_latency_ms  INTEGER,
    notes           TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── AUDIT LOG ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_log (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT,
    user_id         TEXT,
    api_key_id      TEXT,
    action          TEXT NOT NULL,
    resource_type   TEXT,
    resource_id     TEXT,
    request_ip      TEXT,
    request_method  TEXT,
    request_path    TEXT,
    status_code     INTEGER,
    duration_ms     INTEGER,
    payload_hash    TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── WEBHOOKS ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS webhooks (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    url             TEXT NOT NULL,
    events          TEXT DEFAULT '["score.completed","risk.flag"]',
    secret          TEXT NOT NULL,
    is_active       BOOLEAN DEFAULT 1,
    retry_count     INTEGER DEFAULT 3,
    last_triggered  DATETIME,
    total_sent      INTEGER DEFAULT 0,
    total_failed    INTEGER DEFAULT 0,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── WEBHOOK DELIVERIES ────────────────────────────────────────
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    webhook_id      TEXT NOT NULL REFERENCES webhooks(id),
    event           TEXT NOT NULL,
    payload         TEXT NOT NULL,
    response_code   INTEGER,
    response_body   TEXT,
    attempt         INTEGER DEFAULT 1,
    delivered       BOOLEAN DEFAULT 0,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── EDUCATION MODULES ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS education_modules (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT REFERENCES lenders(id),
    title           TEXT NOT NULL,
    content         TEXT NOT NULL,
    audience        TEXT DEFAULT 'customer' CHECK(audience IN ('customer','lender_team','both')),
    category        TEXT CHECK(category IN ('credit_scoring','repayment','debt_management','savings','compliance','ai_literacy','inclusion','other')),
    language        TEXT DEFAULT 'en' CHECK(language IN ('en','sw','kikuyu','luo','kalenjin')),
    is_global       BOOLEAN DEFAULT 0,
    ai_generated    BOOLEAN DEFAULT 0,
    segment_tags    TEXT DEFAULT '[]',
    view_count      INTEGER DEFAULT 0,
    is_published    BOOLEAN DEFAULT 0,
    created_by      TEXT REFERENCES lender_users(id),
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── PORTFOLIO SNAPSHOTS (daily) ────────────────────────────────
CREATE TABLE IF NOT EXISTS portfolio_snapshots (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    snapshot_date   DATE NOT NULL,
    total_customers INTEGER DEFAULT 0,
    scored_customers INTEGER DEFAULT 0,
    avg_score       REAL DEFAULT 0,
    total_disbursed_ksh REAL DEFAULT 0,
    performing_ksh  REAL DEFAULT 0,
    at_risk_ksh     REAL DEFAULT 0,
    npls_ksh        REAL DEFAULT 0,
    default_rate    REAL DEFAULT 0,
    score_dist      TEXT DEFAULT '{}',
    risk_dist       TEXT DEFAULT '{}',
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(lender_id, snapshot_date)
);

-- ── INDEXES ───────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_customers_lender    ON customers(lender_id);
CREATE INDEX IF NOT EXISTS idx_customers_phone     ON customers(phone);
CREATE INDEX IF NOT EXISTS idx_customers_id_no     ON customers(national_id);
CREATE INDEX IF NOT EXISTS idx_scores_customer     ON credit_scores(customer_id);
CREATE INDEX IF NOT EXISTS idx_scores_lender       ON credit_scores(lender_id);
CREATE INDEX IF NOT EXISTS idx_scores_created      ON credit_scores(created_at);
CREATE INDEX IF NOT EXISTS idx_txns_customer       ON transactions(customer_id);
CREATE INDEX IF NOT EXISTS idx_txns_date           ON transactions(txn_date);
CREATE INDEX IF NOT EXISTS idx_txns_source         ON transactions(source);
CREATE INDEX IF NOT EXISTS idx_txns_type           ON transactions(txn_type);
CREATE INDEX IF NOT EXISTS idx_loans_customer      ON loan_applications(customer_id);
CREATE INDEX IF NOT EXISTS idx_loans_status        ON loan_applications(status);
CREATE INDEX IF NOT EXISTS idx_repay_loan          ON repayments(loan_id);
CREATE INDEX IF NOT EXISTS idx_repay_due           ON repayments(due_date);
CREATE INDEX IF NOT EXISTS idx_audit_lender        ON audit_log(lender_id);
CREATE INDEX IF NOT EXISTS idx_audit_created       ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_sms_customer        ON sms_messages(customer_id);
CREATE INDEX IF NOT EXISTS idx_docs_customer       ON documents(customer_id);
CREATE INDEX IF NOT EXISTS idx_portfolio_lender    ON portfolio_snapshots(lender_id, snapshot_date);

-- ══════════════════════════════════════════════════════════════
-- KreditaAI SaaS Extension Tables
-- Added for: multi-tenancy, billing, compliance, security, ops
-- ══════════════════════════════════════════════════════════════

-- ── SUBSCRIPTION PLANS ──────────────────────────────────────────
CREATE TABLE IF NOT EXISTS lender_subscriptions (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    plan            TEXT NOT NULL DEFAULT 'starter' CHECK(plan IN ('starter','growth','enterprise')),
    status          TEXT NOT NULL DEFAULT 'trialing' CHECK(status IN ('trialing','active','past_due','cancelled','suspended')),
    started_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    trial_ends      DATETIME,
    next_billing    DATE,
    cancelled_at    DATETIME,
    cancel_reason   TEXT,
    stripe_sub_id   TEXT,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── BILLING USAGE (monthly) ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS billing_usage (
    id                    TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id             TEXT NOT NULL REFERENCES lenders(id),
    period                TEXT NOT NULL,
    scores_used           INTEGER DEFAULT 0,
    api_calls_used        INTEGER DEFAULT 0,
    crb_queries           INTEGER DEFAULT 0,
    sms_parsed            INTEGER DEFAULT 0,
    docs_processed        INTEGER DEFAULT 0,
    overage_charges_ksh   REAL DEFAULT 0,
    created_at            DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(lender_id, period)
);

-- ── INVOICES ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS invoices (
    id              TEXT PRIMARY KEY,
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    period          TEXT NOT NULL,
    plan            TEXT,
    total_ksh       REAL,
    vat_ksh         REAL,
    status          TEXT DEFAULT 'pending' CHECK(status IN ('pending','paid','failed','void','waived')),
    mpesa_ref       TEXT,
    stripe_charge_id TEXT,
    payload         TEXT,
    due_date        DATE,
    paid_at         DATETIME,
    failure_reason  TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── KYB APPLICATIONS ────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS kyb_applications (
    id                   TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id            TEXT NOT NULL REFERENCES lenders(id),
    status               TEXT DEFAULT 'submitted' CHECK(status IN ('submitted','under_review','approved','rejected','more_info_needed')),
    institution_type     TEXT,
    registration_number  TEXT,
    kra_pin              TEXT,
    cbk_license          TEXT,
    contact_name         TEXT,
    contact_email        TEXT,
    contact_phone        TEXT,
    payload              TEXT,
    review_notes         TEXT,
    reviewed_by          TEXT,
    submitted_at         DATETIME DEFAULT CURRENT_TIMESTAMP,
    reviewed_at          DATETIME
);

-- ── CONSENT RECORDS (DPA 2019) ───────────────────────────────────
CREATE TABLE IF NOT EXISTS consent_records (
    id               TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    customer_id      TEXT NOT NULL REFERENCES customers(id),
    lender_id        TEXT NOT NULL REFERENCES lenders(id),
    consent_version  TEXT NOT NULL,
    data_types_json  TEXT DEFAULT '[]',
    channel          TEXT CHECK(channel IN ('app','ussd','web','sms','paper','api')),
    ip_address       TEXT,
    user_agent       TEXT,
    is_active        BOOLEAN DEFAULT 1,
    consented_at     DATETIME DEFAULT CURRENT_TIMESTAMP,
    withdrawn_at     DATETIME,
    withdrawal_reason TEXT
);

-- ── ERASURE REQUESTS (DPA Right to be Forgotten) ─────────────────
CREATE TABLE IF NOT EXISTS erasure_requests (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    customer_id     TEXT NOT NULL,
    lender_id       TEXT NOT NULL,
    trigger         TEXT,
    requester_id    TEXT,
    requested_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
    scheduled_for   DATE,
    completed_at    DATETIME,
    status          TEXT DEFAULT 'pending' CHECK(status IN ('pending','in_progress','completed','failed'))
);

-- ── MFA SESSIONS ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS mfa_challenges (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id         TEXT NOT NULL REFERENCES lender_users(id),
    challenge_token TEXT NOT NULL UNIQUE,
    expires_at      DATETIME NOT NULL,
    used            BOOLEAN DEFAULT 0,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── RATE LIMIT LOG ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS rate_limit_violations (
    id          TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id   TEXT,
    ip_address  TEXT,
    endpoint    TEXT,
    limit_type  TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── PASSWORD RESET TOKENS ────────────────────────────────────────
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id          TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    user_id     TEXT NOT NULL REFERENCES lender_users(id),
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  DATETIME NOT NULL,
    used        BOOLEAN DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── CRB REPORTS ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS crb_reports (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT NOT NULL REFERENCES lenders(id),
    report_date     DATE,
    record_count    INTEGER DEFAULT 0,
    status          TEXT DEFAULT 'generated' CHECK(status IN ('generated','submitted','accepted','rejected')),
    payload         TEXT,
    submitted_at    DATETIME,
    crb_name        TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── DPIA COMPLETIONS ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS dpia_completions (
    requirement_id  TEXT PRIMARY KEY,
    completed_by    TEXT,
    notes           TEXT,
    completed_at    DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── BIAS AUDIT RESULTS ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS bias_audits (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    lender_id       TEXT REFERENCES lenders(id),
    audit_date      DATE,
    dimension       TEXT CHECK(dimension IN ('gender','county','employment','age')),
    group_a         TEXT,
    group_b         TEXT,
    score_gap       REAL,
    approval_gap    REAL,
    within_threshold BOOLEAN,
    notes           TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── WORKER JOBS (async task queue) ───────────────────────────────
CREATE TABLE IF NOT EXISTS worker_jobs (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    job_type        TEXT NOT NULL,
    lender_id       TEXT,
    payload         TEXT DEFAULT '{}',
    status          TEXT DEFAULT 'pending' CHECK(status IN ('pending','running','completed','failed','retrying')),
    attempts        INTEGER DEFAULT 0,
    max_attempts    INTEGER DEFAULT 3,
    result          TEXT,
    error           TEXT,
    scheduled_for   DATETIME DEFAULT CURRENT_TIMESTAMP,
    started_at      DATETIME,
    completed_at    DATETIME,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── SYSTEM HEALTH SNAPSHOTS ───────────────────────────────────────
CREATE TABLE IF NOT EXISTS health_snapshots (
    id              TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    db_ok           BOOLEAN,
    api_latency_ms  INTEGER,
    queue_depth     INTEGER DEFAULT 0,
    active_lenders  INTEGER DEFAULT 0,
    scores_today    INTEGER DEFAULT 0,
    error_rate_pct  REAL DEFAULT 0,
    snapshot_at     DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── LENDER ONBOARDING STEPS ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS onboarding_progress (
    lender_id       TEXT PRIMARY KEY REFERENCES lenders(id),
    kyb_done        BOOLEAN DEFAULT 0,
    plan_chosen     BOOLEAN DEFAULT 0,
    api_key_created BOOLEAN DEFAULT 0,
    first_score_run BOOLEAN DEFAULT 0,
    webhook_set     BOOLEAN DEFAULT 0,
    team_invited    BOOLEAN DEFAULT 0,
    completed_at    DATETIME,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── SaaS INDEXES ─────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_subs_lender     ON lender_subscriptions(lender_id);
CREATE INDEX IF NOT EXISTS idx_usage_period    ON billing_usage(lender_id, period);
CREATE INDEX IF NOT EXISTS idx_invoices_lender ON invoices(lender_id);
CREATE INDEX IF NOT EXISTS idx_consent_cust    ON consent_records(customer_id, lender_id);
CREATE INDEX IF NOT EXISTS idx_erasure_status  ON erasure_requests(status, scheduled_for);
CREATE INDEX IF NOT EXISTS idx_jobs_status     ON worker_jobs(status, scheduled_for);
CREATE INDEX IF NOT EXISTS idx_kyb_lender      ON kyb_applications(lender_id);
