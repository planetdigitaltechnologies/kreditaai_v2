"""KreditaAI SaaS — Centralised Configuration"""
import os, secrets
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent.resolve()

class Settings:
    APP_NAME    = os.getenv('APP_NAME', 'KreditaAI')
    VERSION     = '3.0.0'
    ENV         = os.getenv('ENV', 'development')
    PORT        = int(os.getenv('PORT', 8000))
    DEBUG       = os.getenv('DEBUG', 'false').lower() == 'true'
    APP_URL     = os.getenv('APP_URL', 'http://localhost:8000')

    # Secret key — MUST be set in production via env var
    SECRET_KEY  = os.getenv('SECRET_KEY') or (
        'dev-only-change-in-prod-' + secrets.token_hex(16)
        if os.getenv('ENV','development') == 'development'
        else (_ for _ in ()).throw(RuntimeError('SECRET_KEY must be set in production'))
    )

    # Database
    DB_TYPE     = os.getenv('DB_TYPE', 'sqlite')
    DB_PATH     = os.getenv('DB_PATH', str(BASE_DIR / 'database' / 'kreditaai.db'))
    DB_URL      = os.getenv('DB_URL', '')

    # JWT
    JWT_EXPIRY_HRS     = int(os.getenv('JWT_EXPIRY_HOURS', 8))   # shorter = more secure
    JWT_REFRESH_DAYS   = int(os.getenv('JWT_REFRESH_DAYS', 7))

    # MFA
    MFA_REQUIRED       = os.getenv('MFA_REQUIRED', 'false').lower() == 'true'
    MFA_ISSUER         = os.getenv('MFA_ISSUER', 'KreditaAI')

    # Security
    MAX_LOGIN_ATTEMPTS = int(os.getenv('MAX_LOGIN_ATTEMPTS', 5))
    LOCKOUT_MINUTES    = int(os.getenv('LOCKOUT_MINUTES', 15))
    BCRYPT_ROUNDS      = int(os.getenv('BCRYPT_ROUNDS', 12))

    # Live API keys
    MPESA_BASE_URL        = os.getenv('MPESA_BASE_URL', 'https://sandbox.safaricom.co.ke')
    MPESA_CONSUMER_KEY    = os.getenv('MPESA_CONSUMER_KEY', '')
    MPESA_CONSUMER_SECRET = os.getenv('MPESA_CONSUMER_SECRET', '')
    MPESA_PASSKEY         = os.getenv('MPESA_PASSKEY', '')
    MPESA_SHORTCODE       = os.getenv('MPESA_SHORTCODE', '')
    MPESA_ENV             = os.getenv('MPESA_ENV', 'sandbox')
    AIRTEL_BASE_URL       = os.getenv('AIRTEL_BASE_URL', 'https://openapi.airtel.africa')
    AIRTEL_CLIENT_ID      = os.getenv('AIRTEL_CLIENT_ID', '')
    AIRTEL_CLIENT_SECRET  = os.getenv('AIRTEL_CLIENT_SECRET', '')
    TRANSUNION_API_KEY    = os.getenv('TRANSUNION_API_KEY', '')
    TRANSUNION_BASE_URL   = os.getenv('TRANSUNION_BASE_URL', 'https://ke.transunion.com/api/v1')
    METROPOL_API_KEY      = os.getenv('METROPOL_API_KEY', '')
    METROPOL_BASE_URL     = os.getenv('METROPOL_BASE_URL', 'https://api.metropol.co.ke/v2')

    # Billing
    STRIPE_SECRET_KEY     = os.getenv('STRIPE_SECRET_KEY', '')
    STRIPE_WEBHOOK_SECRET = os.getenv('STRIPE_WEBHOOK_SECRET', '')
    PESAPAL_KEY           = os.getenv('PESAPAL_KEY', '')
    PESAPAL_SECRET        = os.getenv('PESAPAL_SECRET', '')

    # AI
    ANTHROPIC_KEY = os.getenv('ANTHROPIC_API_KEY', '')
    AI_MODEL      = os.getenv('AI_MODEL', 'claude-sonnet-4-6')

    # Storage
    UPLOAD_DIR      = os.getenv('UPLOAD_DIR', str(BASE_DIR / 'uploads'))
    MAX_UPLOAD_MB   = int(os.getenv('MAX_UPLOAD_MB', 16))

    # Compliance
    DATA_RETENTION_DAYS = int(os.getenv('DATA_RETENTION_DAYS', 730))
    CONSENT_VERSION     = os.getenv('CONSENT_VERSION', '1.3')
    DPO_EMAIL           = os.getenv('DPO_EMAIL', 'dpo@kreditaai.co.ke')

    # Notifications
    SMTP_HOST = os.getenv('SMTP_HOST', '')
    SMTP_PORT = int(os.getenv('SMTP_PORT', 587))
    SMTP_USER = os.getenv('SMTP_USER', '')
    SMTP_PASS = os.getenv('SMTP_PASS', '')
    AT_API_KEY = os.getenv('AT_API_KEY', '')  # Africa's Talking SMS

    # Ops
    LOG_LEVEL   = os.getenv('LOG_LEVEL', 'INFO')
    SENTRY_DSN  = os.getenv('SENTRY_DSN', '')

    @classmethod
    def is_production(cls): return cls.ENV == 'production'
    @classmethod
    def is_live_api(cls, source):
        return bool({'mpesa': cls.MPESA_CONSUMER_KEY, 'airtel': cls.AIRTEL_CLIENT_ID,
                     'transunion': cls.TRANSUNION_API_KEY, 'metropol': cls.METROPOL_API_KEY}.get(source,''))

settings = Settings()
