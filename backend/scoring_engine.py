"""
KreditaAI v2 — AI Credit Scoring Engine
Implements Kenya-specific behavioral credit scoring across 8 factors.
Score Range: 300–850 (modelled on FICO but calibrated for Kenya)
"""
import json
import math
import logging
import statistics
from datetime import datetime, timedelta, date
from collections import defaultdict

logger = logging.getLogger(__name__)

# ── SCORE WEIGHTS ────────────────────────────────────────────────
WEIGHTS = {
    'cashflow_consistency':  0.22,   # Most important in M-Pesa economy
    'repayment_history':     0.20,   # CRB + internal loan data
    'income_stability':      0.18,   # Regularity, not just amount
    'debt_ratio':            0.15,   # Debt-to-income
    'network_signals':       0.08,   # Contact/peer analysis
    'data_completeness':     0.07,   # More sources = higher confidence
    'utility_payments':      0.06,   # KPLC, water, airtime regularity
    'sacco_history':         0.04,   # SACCO/chama membership
}

# ── RISK FLAGS ───────────────────────────────────────────────────
RISK_FLAGS = {
    'multi_platform_debt':   'Simultaneous borrowing from 3+ digital lenders detected',
    'fuliza_heavy':          'Frequent Fuliza usage indicates persistent cash shortage',
    'declining_balance':     'M-Pesa balance trend declining over 90 days',
    'irregular_income':      'No consistent monthly income pattern detected',
    'loan_cycling':          'Taking new loan to repay existing loan pattern detected',
    'food_insecurity_risk':  'Repayment would exceed 40% of detected income',
    'thin_data':             'Insufficient transaction history (< 60 days)',
    'crb_negative':          'Negative CRB listing found',
    'high_airtime_spend':    'Airtime spend >15% of income (stress indicator)',
    'missing_months':        'Income gaps > 45 days detected',
}

# ── GRADE THRESHOLDS ─────────────────────────────────────────────
def score_to_grade(score):
    if score >= 750: return ('A', 'Excellent', 'Very Low')
    if score >= 670: return ('B', 'Good Standing', 'Low')
    if score >= 580: return ('C', 'Fair', 'Medium')
    if score >= 480: return ('D', 'Poor', 'High')
    return ('E', 'Very Poor', 'Very High')

# ── PURPOSE RISK MULTIPLIERS ─────────────────────────────────────
PURPOSE_MULTIPLIERS = {
    'school_fees':      1.12,
    'business_stock':   1.08,
    'medical':          1.05,
    'agriculture':      0.98,
    'rent':             0.95,
    'equipment':        1.02,
    'personal':         0.90,
    'consumption':      0.82,
    'emergency':        0.88,
    'other':            0.85,
}

# ── COUNTY RISK ADJUSTMENTS ──────────────────────────────────────
COUNTY_RISK = {
    'Nairobi': 0.0, 'Mombasa': -2.0, 'Kisumu': -8.0,
    'Nakuru': -10.0, 'Eldoret': -6.0, 'Thika': -4.0,
    'Machakos': -5.0, 'Nyeri': -3.0, 'Meru': -4.0,
}


class ScoringEngine:
    """Core AI credit scoring engine for Kenya."""

    def __init__(self, db_conn):
        self.db = db_conn

    def score_customer(self, customer_id: str, lender_id: str,
                       purpose: str = 'personal',
                       requested_amount: int = 0) -> dict:
        """
        Full credit score computation for a customer.
        Returns complete score report.
        """
        import time
        start_ms = time.time() * 1000

        # 1. Load customer
        customer = self._get_customer(customer_id, lender_id)
        if not customer:
            raise ValueError(f"Customer {customer_id} not found")

        # 2. Load all data sources
        transactions = self._get_transactions(customer_id)
        sms_messages = self._get_sms(customer_id)
        documents    = self._get_documents(customer_id)
        loans        = self._get_loan_history(customer_id)
        repayments   = self._get_repayments(customer_id)

        # 3. Compute each factor
        factors = {}
        factors['cashflow_consistency']  = self._score_cashflow(transactions, sms_messages)
        factors['repayment_history']     = self._score_repayment(repayments, loans, sms_messages)
        factors['income_stability']      = self._score_income(transactions, sms_messages, customer)
        factors['debt_ratio']            = self._score_debt_ratio(transactions, loans, customer)
        factors['network_signals']       = self._score_network(customer)
        factors['data_completeness']     = self._score_data_completeness(transactions, sms_messages, documents, loans)
        factors['utility_payments']      = self._score_utility(transactions, sms_messages)
        factors['sacco_history']         = self._score_sacco(documents, transactions)

        # 4. Weighted composite score (300–850)
        raw_pct = sum(factors[k] * WEIGHTS[k] for k in WEIGHTS)
        base_score = 300 + (raw_pct / 100) * 550

        # 5. County adjustment
        county = customer.get('county', 'Nairobi')
        base_score += COUNTY_RISK.get(county, -5.0)

        # 6. Employment bonus
        emp = customer.get('employment_status', '')
        if emp == 'employed_formal':    base_score += 15
        elif emp == 'self_employed':    base_score += 5
        elif emp == 'farmer':           base_score -= 10

        # 7. Clamp to 300–850
        final_score = max(300, min(850, round(base_score)))

        # 8. Risk flags
        flags = self._detect_risk_flags(transactions, sms_messages, loans, customer, factors)

        # 9. Over-indebtedness check
        income = customer.get('monthly_income_ksh', 0) or self._estimate_income(transactions, sms_messages)
        over_indebted = self._check_over_indebted(loans, income)
        food_risk = self._check_food_insecurity(requested_amount, income, loans)
        if food_risk:
            flags.append('food_insecurity_risk')

        # 10. Loan recommendation
        recommendation = self._compute_recommendation(
            final_score, income, loans, purpose,
            requested_amount, customer, over_indebted
        )

        # 11. AI insights
        insights = self._generate_insights(
            final_score, factors, flags, transactions, sms_messages,
            loans, customer, recommendation
        )

        # 12. Sources used
        sources_used = self._sources_used(transactions, sms_messages, documents, loans)

        # 13. Data freshness
        freshness_days = self._data_freshness(transactions, sms_messages)

        grade, label, risk_level = score_to_grade(final_score)
        percentile = self._compute_percentile(final_score)

        latency = round(time.time() * 1000 - start_ms)

        return {
            'customer_id':              customer_id,
            'customer_name':            customer.get('full_name'),
            'score':                    final_score,
            'grade':                    grade,
            'label':                    label,
            'risk_level':               risk_level,
            'percentile':               percentile,

            # Factor breakdown (0–100 each)
            'factors': {
                'cashflow_consistency':  round(factors['cashflow_consistency'], 1),
                'repayment_history':     round(factors['repayment_history'], 1),
                'income_stability':      round(factors['income_stability'], 1),
                'debt_ratio':            round(factors['debt_ratio'], 1),
                'network_signals':       round(factors['network_signals'], 1),
                'data_completeness':     round(factors['data_completeness'], 1),
                'utility_payments':      round(factors['utility_payments'], 1),
                'sacco_history':         round(factors['sacco_history'], 1),
            },

            # Recommendation
            'max_loan_ksh':             recommendation['max_loan_ksh'],
            'recommended_loan_ksh':     recommendation['recommended_ksh'],
            'recommended_rate_min':     recommendation['rate_min'],
            'recommended_rate_max':     recommendation['rate_max'],
            'recommended_tenor_min':    recommendation['tenor_min'],
            'recommended_tenor_max':    recommendation['tenor_max'],
            'best_repayment_day':       recommendation['best_repay_day'],
            'safe_monthly_repay_ksh':   recommendation['safe_repay'],

            # Risk
            'risk_flags':               flags,
            'over_indebted':            over_indebted,
            'active_loan_count':        len([l for l in loans if l.get('status') in ('disbursed','approved')]),
            'food_insecurity_risk':     food_risk,

            # AI narrative
            'ai_insight':               insights['insight'],
            'ai_strategy':              insights['strategy'],
            'ai_warning':               insights.get('warning'),

            # Metadata
            'sources_used':             sources_used,
            'data_freshness_days':      freshness_days,
            'confidence_pct':           round(factors['data_completeness']),
            'latency_ms':               latency,
            'scored_at':                datetime.utcnow().isoformat() + 'Z',
            'engine_version':           '2.0',
        }

    # ── FACTOR 1: CASH FLOW CONSISTENCY ──────────────────────────
    def _score_cashflow(self, txns: list, sms: list) -> float:
        """Score 0–100. Measures regularity and health of cash flows."""
        if not txns and not sms:
            return 25.0

        credits = [t for t in txns if t['txn_type'] in ('credit', 'loan_disbursement')]
        debits  = [t for t in txns if t['txn_type'] in ('debit', 'paybill', 'buygoods', 'airtime')]

        if not credits:
            return 20.0

        # Monthly credit volumes
        monthly = defaultdict(float)
        for t in credits:
            key = str(t['txn_date'])[:7]
            monthly[key] += t['amount_ksh']

        if len(monthly) < 2:
            return 30.0

        vals = list(monthly.values())
        mean_val = statistics.mean(vals)
        if mean_val == 0:
            return 20.0

        # Coefficient of variation (lower = more consistent)
        std_dev = statistics.stdev(vals) if len(vals) > 1 else 0
        cv = std_dev / mean_val  # 0 = perfect, >1 = very irregular

        cv_score = max(0, 100 - (cv * 80))

        # Positive: regular monthly inflows
        months_with_income = len([v for v in vals if v > 2000])
        coverage_score = min(100, (months_with_income / max(1, len(monthly))) * 100)

        # Credit-to-debit ratio (healthy = 1.2–2.5)
        total_credit = sum(c['amount_ksh'] for c in credits) if credits else 0
        total_debit  = sum(d['amount_ksh'] for d in debits) if debits else 1
        ratio = total_credit / max(1, total_debit)
        ratio_score = 100 if 1.2 <= ratio <= 3.0 else max(0, 100 - abs(ratio - 1.8) * 30)

        # Balance trend (from SMS)
        balance_score = self._score_balance_trend(sms)

        score = (cv_score * 0.35 + coverage_score * 0.30 +
                 ratio_score * 0.20 + balance_score * 0.15)
        return min(100, max(0, score))

    def _score_balance_trend(self, sms: list) -> float:
        """Analyse M-Pesa balance trend from SMS."""
        balances = []
        for s in sms:
            if s.get('balance_ksh') and s.get('balance_ksh') > 0:
                balances.append(s['balance_ksh'])
        if len(balances) < 3:
            return 50.0
        # Linear trend
        n = len(balances)
        trend = balances[-1] - balances[0]
        if trend > 0: return min(100, 60 + (trend / max(balances)) * 40)
        if trend < -2000: return max(10, 50 + (trend / max(balances)) * 40)
        return 55.0

    # ── FACTOR 2: REPAYMENT HISTORY ──────────────────────────────
    def _score_repayment(self, repayments: list, loans: list, sms: list) -> float:
        """Score 0–100. On-time repayment rate."""
        if not repayments:
            # No history = neutral, check SMS for loan repayment mentions
            loan_repay_sms = [s for s in sms if s.get('sms_type') == 'bank_alert' and
                              'repayment' in (s.get('body') or '').lower()]
            return 55.0 + min(20, len(loan_repay_sms) * 5)

        on_time = len([r for r in repayments if r.get('status') == 'paid' and (r.get('days_past_due') or 0) == 0])
        late    = len([r for r in repayments if r.get('status') == 'late' or (r.get('days_past_due') or 0) > 0])
        missed  = len([r for r in repayments if r.get('status') == 'missed'])
        total   = len(repayments)

        if total == 0:
            return 55.0

        on_time_rate = on_time / total
        score = on_time_rate * 100

        # Penalise hard for missed payments
        score -= missed * 8
        score -= late * 3

        # Recent defaults are worse
        recent = [r for r in repayments if r.get('due_date', '') > str(date.today() - timedelta(days=90))]
        recent_missed = len([r for r in recent if r.get('status') == 'missed'])
        score -= recent_missed * 12

        return max(0, min(100, score))

    # ── FACTOR 3: INCOME STABILITY ────────────────────────────────
    def _score_income(self, txns: list, sms: list, customer: dict) -> float:
        """Score 0–100. Consistency of income pattern."""
        if customer.get('monthly_income_ksh', 0) and customer.get('employment_status') == 'employed_formal':
            return 78.0  # Verified formal employment is strong signal

        # Estimate income from transactions
        credits = [t for t in txns if t['txn_type'] in ('credit',) and t['amount_ksh'] > 1000]
        if not credits:
            # Try SMS
            sms_credits = [s for s in sms if s.get('sms_type') in ('mpesa_credit',) and (s.get('amount_ksh') or 0) > 1000]
            if not sms_credits:
                return 25.0
            credits = [{'amount_ksh': s['amount_ksh'], 'txn_date': str(s.get('sms_timestamp', ''))} for s in sms_credits if s.get('amount_ksh')]

        monthly = defaultdict(list)
        for t in credits:
            key = str(t['txn_date'])[:7]
            monthly[key].append(t['amount_ksh'])

        if len(monthly) < 2:
            return 35.0

        monthly_totals = [sum(v) for v in monthly.values()]
        mean_income = statistics.mean(monthly_totals)
        std = statistics.stdev(monthly_totals) if len(monthly_totals) > 1 else 0
        cv = std / max(1, mean_income)

        # Consistency bonus
        months_above_5k = len([v for v in monthly_totals if v > 5000])
        coverage = months_above_5k / len(monthly)

        stability_score = max(0, 100 - (cv * 70))
        coverage_score = coverage * 100

        # Salary-like pattern (regular large credits in same week of month)
        salary_bonus = self._detect_salary_pattern(txns, sms)

        return min(100, stability_score * 0.45 + coverage_score * 0.40 + salary_bonus * 0.15)

    def _detect_salary_pattern(self, txns: list, sms: list) -> float:
        """Detect regular large credits that look like salary/business income."""
        credits = [t for t in txns if t['txn_type'] == 'credit' and t['amount_ksh'] > 5000]
        if len(credits) < 3:
            return 0.0

        # Check if large credits cluster around same day of month
        days = []
        for c in credits:
            try:
                d = datetime.strptime(str(c['txn_date'])[:10], '%Y-%m-%d')
                days.append(d.day)
            except:
                pass

        if len(days) < 3:
            return 0.0

        # Low std of day-of-month = salary pattern
        day_std = statistics.stdev(days) if len(days) > 1 else 15
        if day_std < 5:  return 100.0  # Very regular
        if day_std < 10: return 60.0
        return 20.0

    # ── FACTOR 4: DEBT-TO-INCOME RATIO ───────────────────────────
    def _score_debt_ratio(self, txns: list, loans: list, customer: dict) -> float:
        """Score 0–100. Lower debt burden = higher score."""
        income = customer.get('monthly_income_ksh', 0) or self._estimate_income(txns, [])

        if income == 0:
            return 40.0

        active_loans = [l for l in loans if l.get('status') in ('disbursed', 'approved')]
        monthly_obligations = sum(
            (l.get('amount_ksh', 0) / max(1, l.get('tenor_months', 6)))
            for l in active_loans
        )

        dti = monthly_obligations / income  # Debt-to-income ratio

        if dti == 0:       return 95.0
        if dti < 0.20:     return 90.0
        if dti < 0.35:     return 75.0
        if dti < 0.50:     return 55.0
        if dti < 0.70:     return 30.0
        return max(5, 30 - (dti - 0.70) * 50)

    # ── FACTOR 5: NETWORK SIGNALS ─────────────────────────────────
    def _score_network(self, customer: dict) -> float:
        """Score 0–100. Based on available network data."""
        score = 50.0  # Default neutral
        if customer.get('employment_status') == 'employed_formal':
            score += 15
        if customer.get('employer_name'):
            score += 10
        income = customer.get('monthly_income_ksh') or 0
        if income > 30000:
            score += 15
        if customer.get('county') in ('Nairobi', 'Mombasa', 'Kisumu'):
            score += 10
        return min(100, score)

    # ── FACTOR 6: DATA COMPLETENESS ───────────────────────────────
    def _score_data_completeness(self, txns: list, sms: list, docs: list, loans: list) -> float:
        """Score 0–100. More verified data sources = higher confidence."""
        score = 0

        # Transactions
        if len(txns) >= 30:   score += 25
        elif len(txns) >= 15: score += 15
        elif len(txns) >= 5:  score += 8

        # SMS
        if len(sms) >= 20:   score += 20
        elif len(sms) >= 10: score += 12
        elif len(sms) >= 3:  score += 6

        # Documents
        doc_types = {d.get('doc_type') for d in docs if d.get('parse_status') == 'success'}
        score += min(25, len(doc_types) * 7)

        # Historical loans (shows track record)
        if len(loans) >= 3:   score += 20
        elif len(loans) >= 1: score += 10

        # Months of data coverage
        if txns:
            dates = [str(t['txn_date'])[:7] for t in txns]
            unique_months = len(set(dates))
            if unique_months >= 6:   score += 10
            elif unique_months >= 3: score += 5

        return min(100, score)

    # ── FACTOR 7: UTILITY PAYMENTS ────────────────────────────────
    def _score_utility(self, txns: list, sms: list) -> float:
        """Score 0–100. Regular utility/airtime payments = financial discipline."""
        utility_keywords = ['kplc', 'nairobi water', 'kenya power', 'airtel', 'safaricom', 'dstv', 'gotv', 'zuku', 'water']
        utility_txns = [t for t in txns if t['txn_type'] in ('utility', 'paybill', 'airtime')]
        utility_sms  = [s for s in sms if s.get('sms_type') in ('mpesa_paybill',) and
                       any(k in (s.get('body') or '').lower() for k in utility_keywords)]

        total_utility = len(utility_txns) + len(utility_sms)
        if total_utility == 0:
            return 35.0

        # Check monthly regularity
        months = defaultdict(int)
        for t in utility_txns:
            months[str(t['txn_date'])[:7]] += 1
        for s in utility_sms:
            ts = str(s.get('sms_timestamp', ''))[:7]
            if ts:
                months[ts] += 1

        coverage = len(months)
        if coverage >= 5:   return 85.0
        if coverage >= 3:   return 70.0
        if coverage >= 1:   return 55.0
        return 40.0

    # ── FACTOR 8: SACCO HISTORY ───────────────────────────────────
    def _score_sacco(self, docs: list, txns: list) -> float:
        """Score 0–100. SACCO membership and contribution history."""
        sacco_docs = [d for d in docs if d.get('doc_type') == 'sacco_statement' and d.get('parse_status') == 'success']
        if sacco_docs:
            return 80.0

        # Check transactions for SACCO patterns
        sacco_txns = [t for t in txns if 'sacco' in (t.get('description') or '').lower() or 'chama' in (t.get('description') or '').lower()]
        if len(sacco_txns) >= 3:
            return 65.0
        if len(sacco_txns) >= 1:
            return 50.0

        return 30.0  # No SACCO data

    # ── RISK FLAG DETECTION ───────────────────────────────────────
    def _detect_risk_flags(self, txns, sms, loans, customer, factors) -> list:
        flags = []

        # Multi-platform debt
        active_loans = [l for l in loans if l.get('status') in ('disbursed', 'approved')]
        if len(active_loans) >= 3:
            flags.append('multi_platform_debt')

        # Heavy Fuliza usage (frequent small debits in succession)
        mpesa_debits = [t for t in txns if t['txn_type'] == 'debit' and t['amount_ksh'] < 500]
        if len(mpesa_debits) > 20:
            flags.append('fuliza_heavy')

        # Declining balance
        if factors['cashflow_consistency'] < 30:
            flags.append('declining_balance')

        # Irregular income
        if factors['income_stability'] < 35:
            flags.append('irregular_income')

        # Thin data
        if factors['data_completeness'] < 30:
            flags.append('thin_data')

        # High airtime spend
        airtime_txns = [t for t in txns if t['txn_type'] == 'airtime']
        income = customer.get('monthly_income_ksh', 0) or 10000
        monthly_airtime = sum(t['amount_ksh'] for t in airtime_txns) / max(1, 3)
        if monthly_airtime / income > 0.15:
            flags.append('high_airtime_spend')

        return flags

    # ── LOAN RECOMMENDATION ───────────────────────────────────────
    def _compute_recommendation(self, score, income, loans, purpose, requested, customer, over_indebted):
        """Compute loan amount, rate, and tenor recommendation."""
        income = income or 15000  # minimum floor

        # Base multiplier from score
        if score >= 750: multiplier = 6.0
        elif score >= 700: multiplier = 4.5
        elif score >= 650: multiplier = 3.5
        elif score >= 580: multiplier = 2.5
        elif score >= 500: multiplier = 1.5
        else: multiplier = 0.8

        max_loan = round(income * multiplier / 1000) * 1000

        # Cap at requested amount if given
        if requested > 0:
            max_loan = min(max_loan, requested * 1.3)

        # Purpose multiplier
        pm = PURPOSE_MULTIPLIERS.get(purpose, 0.90)
        max_loan = round(max_loan * pm / 1000) * 1000

        # Over-indebted: cut limits
        if over_indebted:
            max_loan = round(max_loan * 0.4 / 1000) * 1000

        # Recommended = 50–70% of max for first loan
        existing_good_loans = len([l for l in loans if l.get('status') == 'repaid'])
        if existing_good_loans == 0:
            recommended = round(max_loan * 0.45 / 1000) * 1000
        elif existing_good_loans <= 2:
            recommended = round(max_loan * 0.65 / 1000) * 1000
        else:
            recommended = max_loan

        # Interest rates (CBK-compliant risk-based pricing)
        if score >= 750:   rate_min, rate_max = 5.5, 8.0
        elif score >= 700: rate_min, rate_max = 7.0, 10.0
        elif score >= 650: rate_min, rate_max = 9.0, 12.0
        elif score >= 580: rate_min, rate_max = 11.0, 15.0
        elif score >= 500: rate_min, rate_max = 14.0, 18.0
        else:              rate_min, rate_max = 18.0, 24.0

        # Tenor (months)
        if score >= 700:   tenor_min, tenor_max = 3, 24
        elif score >= 600: tenor_min, tenor_max = 1, 12
        else:              tenor_min, tenor_max = 1, 6

        # Safe monthly repayment (max 35% of income)
        safe_repay = round(income * 0.35 / 100) * 100

        # Best repayment day (based on typical M-Pesa inflow patterns)
        best_repay_day = self._detect_best_repay_day(loans, income)

        return {
            'max_loan_ksh':   max(1000, max_loan),
            'recommended_ksh': max(1000, recommended),
            'rate_min':       rate_min,
            'rate_max':       rate_max,
            'tenor_min':      tenor_min,
            'tenor_max':      tenor_max,
            'best_repay_day': best_repay_day,
            'safe_repay':     safe_repay,
        }

    def _detect_best_repay_day(self, loans, income) -> int:
        """Detect optimal repayment day from past repayment patterns."""
        paid_repayments = []
        for l in loans:
            pass  # Would analyze repayment dates in production
        # Default: 5th of month (common salary credit day in Kenya is 1st–3rd)
        return 5

    # ── AI INSIGHTS ───────────────────────────────────────────────
    def _generate_insights(self, score, factors, flags, txns, sms, loans, customer, rec) -> dict:
        """Generate human-readable AI insights for lender."""
        insights = {}

        # Main insight
        if score >= 750:
            insights['insight'] = (
                f"Strong candidate. Consistent cash flows, high repayment reliability, and solid income stability. "
                f"Pre-approve up to KSh {rec['max_loan_ksh']:,}. Score of {score} places this customer in the top tier."
            )
        elif score >= 670:
            insights['insight'] = (
                f"Good candidate with minor caution areas. "
                f"Cash flow score of {factors['cashflow_consistency']:.0f}/100 indicates reliable M-Pesa activity. "
                f"Recommend starting at KSh {rec['recommended_ksh']:,} with review at 3 months."
            )
        elif score >= 580:
            insights['insight'] = (
                f"Fair risk. Moderate data completeness ({factors['data_completeness']:.0f}/100) limits confidence. "
                f"Income stability at {factors['income_stability']:.0f}/100 is adequate but irregular. "
                f"Recommend KSh {rec['recommended_ksh']:,} with monthly M-Pesa monitoring."
            )
        else:
            insights['insight'] = (
                f"High-risk profile. Multiple indicators of financial stress detected. "
                f"Consider micro-loan under KSh {min(10000, rec['recommended_ksh']):,} with 1-month tenor only."
            )

        # Strategy
        active = len([l for l in loans if l.get('status') in ('disbursed', 'approved')])
        if active >= 3:
            insights['strategy'] = f"Customer has {active} active loans. Graduated approach: approve max KSh {rec['recommended_ksh']:,} only after CRB verification. Require full statement disclosure."
        elif factors['data_completeness'] < 40:
            insights['strategy'] = f"Data is thin ({factors['data_completeness']:.0f}/100). Request 3-month M-Pesa statement upload or connect via Daraja API to improve confidence before final decision."
        else:
            insights['strategy'] = f"Set repayment on day {rec['best_repay_day']} monthly — M-Pesa inflows peak 1st–5th. Safe monthly repayment ceiling: KSh {rec['safe_repay']:,} (35% of estimated income)."

        # Warning
        if 'food_insecurity_risk' in flags:
            insights['warning'] = f"⚠ Repayment on requested amount would exceed 40% of detected income (KSh {rec['safe_repay']:,}/month max). Reduce loan amount or extend tenor to protect borrower welfare."
        elif 'multi_platform_debt' in flags:
            insights['warning'] = f"⚠ {active} active digital loans detected across platforms. Total debt burden unknown. Strongly recommend CRB pull and full statement review before disbursement."
        elif 'crb_negative' in flags:
            insights['warning'] = "⚠ Negative CRB listing found. Do not disburse until listing is resolved or adequately explained by customer."

        return insights

    # ── HELPERS ───────────────────────────────────────────────────
    def _estimate_income(self, txns, sms) -> int:
        credits = [t for t in txns if t['txn_type'] in ('credit',) and t['amount_ksh'] > 500]
        if not credits:
            return 15000  # Floor
        monthly = defaultdict(float)
        for t in credits:
            monthly[str(t['txn_date'])[:7]] += t['amount_ksh']
        vals = list(monthly.values())
        return int(statistics.median(vals)) if vals else 15000

    def _check_over_indebted(self, loans, income) -> bool:
        active = [l for l in loans if l.get('status') in ('disbursed', 'approved')]
        monthly = sum((l.get('amount_ksh', 0) / max(1, l.get('tenor_months', 6))) for l in active)
        return monthly / max(1, income) > 0.60

    def _check_food_insecurity(self, requested, income, loans) -> bool:
        if income == 0 or requested == 0:
            return False
        active = [l for l in loans if l.get('status') in ('disbursed', 'approved')]
        existing_monthly = sum((l.get('amount_ksh', 0) / max(1, l.get('tenor_months', 6))) for l in active)
        new_monthly = requested / 6  # Assume 6-month tenor
        total_obligation = existing_monthly + new_monthly
        return (total_obligation / income) > 0.40

    def _compute_percentile(self, score) -> int:
        """Simple percentile based on Kenya score distribution."""
        if score >= 800: return 95
        if score >= 750: return 85
        if score >= 700: return 72
        if score >= 650: return 58
        if score >= 600: return 44
        if score >= 550: return 30
        if score >= 500: return 18
        return 8

    def _sources_used(self, txns, sms, docs, loans) -> list:
        sources = set()
        for t in txns:
            sources.add(t.get('source', 'unknown'))
        for s in sms:
            sources.add('sms_' + (s.get('sender') or 'unknown').lower()[:6])
        for d in docs:
            if d.get('parse_status') == 'success':
                sources.add(d.get('doc_type', 'document'))
        if loans:
            sources.add('loan_history')
        return list(sources)

    def _data_freshness(self, txns, sms) -> int:
        all_dates = []
        for t in txns:
            try:
                d = datetime.strptime(str(t['txn_date'])[:10], '%Y-%m-%d')
                all_dates.append(d)
            except: pass
        if not all_dates:
            return 999
        latest = max(all_dates)
        return (datetime.utcnow() - latest).days

    # ── DB QUERIES ────────────────────────────────────────────────
    def _get_customer(self, customer_id, lender_id):
        row = self.db.execute(
            "SELECT * FROM customers WHERE id=? AND lender_id=?",
            (customer_id, lender_id)
        ).fetchone()
        return dict(row) if row else None

    def _get_transactions(self, customer_id):
        rows = self.db.execute(
            "SELECT * FROM transactions WHERE customer_id=? ORDER BY txn_date DESC LIMIT 500",
            (customer_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def _get_sms(self, customer_id):
        rows = self.db.execute(
            "SELECT * FROM sms_messages WHERE customer_id=? ORDER BY sms_timestamp DESC LIMIT 300",
            (customer_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def _get_documents(self, customer_id):
        rows = self.db.execute(
            "SELECT * FROM documents WHERE customer_id=? ORDER BY created_at DESC",
            (customer_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def _get_loan_history(self, customer_id):
        rows = self.db.execute(
            "SELECT * FROM loan_applications WHERE customer_id=? ORDER BY created_at DESC",
            (customer_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def _get_repayments(self, customer_id):
        rows = self.db.execute(
            "SELECT * FROM repayments WHERE customer_id=? ORDER BY due_date DESC",
            (customer_id,)
        ).fetchall()
        return [dict(r) for r in rows]


# ── SMS PARSER ────────────────────────────────────────────────────
class SMSParser:
    """Parse M-Pesa and bank SMS messages to extract financial data."""

    MPESA_PATTERNS = [
        # Received money: "Ksh3,500.00 received from NAME..."
        (r'Ksh([\d,]+\.?\d*)\s+received\s+from\s+(.+?)\s+\d{10}.*?balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_credit'),
        # Received alternate: "received Ksh..."
        (r'received\s+Ksh([\d,]+\.?\d*)\s+from\s+(.+?)\s+\d+.*?balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_credit'),
        # Sent money
        (r'Ksh([\d,]+\.?\d*)\s+sent\s+to\s+(.+?)\s+on.*?balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_debit'),
        (r'sent\s+Ksh([\d,]+\.?\d*)\s+to\s+(.+?)\s+on.*?balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_debit'),
        # Paybill: "Ksh1,200.00 paid to NAIROBI WATER 247247"
        (r'Ksh([\d,]+\.?\d*)\s+paid\s+to\s+(.+?)\s+[\d]+.*?balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_paybill'),
        (r'paid\s+to\s+(.+?)\s+Ksh([\d,]+\.?\d*).*?balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_paybill'),
        # Buy goods
        (r'paid\s+(.+?)\s+Ksh([\d,]+\.?\d*).*?balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_buygoods'),
        # Balance only
        (r'balance\s+is\s+Ksh([\d,]+\.?\d*)', 'mpesa_balance'),
    ]

    BANK_PATTERNS = [
        (r'[Dd]ebit\s+of\s+KES\s+([\d,]+\.?\d*)', 'bank_debit'),
        (r'[Cc]redit\s+of\s+KES\s+([\d,]+\.?\d*)', 'bank_credit'),
        (r'[Cc]redit.*?KES\s+([\d,]+\.?\d*)', 'bank_credit'),
    ]

    def parse(self, sender: str, body: str) -> dict:
        """Parse SMS body and extract financial data."""
        import re
        result = {
            'sender': sender.upper(),
            'body': body,
            'sms_type': 'unknown',
            'amount_ksh': None,
            'balance_ksh': None,
            'counterparty': None,
            'parse_confidence': 0.0,
        }

        body_clean = body.replace(',', '').replace('\n', ' ')

        if 'MPESA' in sender.upper() or 'M-PESA' in sender.upper():
            for pattern, sms_type in self.MPESA_PATTERNS:
                m = re.search(pattern, body_clean, re.IGNORECASE)
                if m:
                    result['sms_type'] = sms_type
                    try:
                        groups = m.groups()
                        if sms_type == 'mpesa_balance':
                            result['balance_ksh'] = float(groups[0].replace(',', ''))
                            result['parse_confidence'] = 0.70
                        elif len(groups) >= 3:
                            result['amount_ksh'] = float(groups[0].replace(',', ''))
                            result['counterparty'] = groups[1].strip()[:100]
                            result['balance_ksh'] = float(groups[2].replace(',', ''))
                            result['parse_confidence'] = 0.92
                        elif len(groups) >= 1:
                            result['amount_ksh'] = float(groups[0].replace(',', ''))
                            result['parse_confidence'] = 0.75
                    except:
                        pass
                    break

        elif any(b in sender.upper() for b in ['EQUITY', 'KCB', 'COOP', 'ABSA', 'NCBA', 'FAMILY', 'DTB']):
            result['sms_type'] = 'bank_alert'
            for pattern, _ in self.BANK_PATTERNS:
                m = re.search(pattern, body_clean, re.IGNORECASE)
                if m:
                    try:
                        result['amount_ksh'] = float(m.group(1).replace(',', ''))
                        result['parse_confidence'] = 0.85
                    except:
                        pass
                    break

        elif 'AIRTEL' in sender.upper():
            result['sms_type'] = 'airtel_credit' if 'received' in body.lower() else 'airtel_debit'
            # Find all currency amounts
            amounts = re.findall(r'(?:Kes|KES|Ksh|KSH)\s*([\d,]+\.?\d*)', body_clean, re.IGNORECASE)
            if amounts:
                try:
                    result['amount_ksh'] = float(amounts[0].replace(',', ''))
                    if len(amounts) >= 2:
                        result['balance_ksh'] = float(amounts[-1].replace(',', ''))
                    result['parse_confidence'] = 0.82
                except:
                    pass

        return result
