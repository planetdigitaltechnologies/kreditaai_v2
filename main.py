#!/usr/bin/env python3
"""KreditaAI SaaS v3 — Entry Point. python3 main.py"""
import os, sys, signal, logging
from pathlib import Path

BASE_DIR = Path(__file__).parent.resolve()
sys.path.insert(0, str(BASE_DIR))

# Load .env
env_file = BASE_DIR / 'config' / '.env'
if env_file.exists():
    for line in open(env_file):
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            os.environ.setdefault(k.strip(), v.strip())

# Logging
(BASE_DIR / 'logs').mkdir(exist_ok=True)
(BASE_DIR / 'uploads').mkdir(exist_ok=True)
logging.basicConfig(
    level=getattr(logging, os.getenv('LOG_LEVEL','INFO')),
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    handlers=[logging.StreamHandler(sys.stdout),
              logging.FileHandler(str(BASE_DIR/'logs'/'app.log'), mode='a')]
)
logger = logging.getLogger('kreditaai.main')

from backend.app import create_app, hash_password
from database.db import get_db

app = create_app()

# Serve frontend
from flask import send_from_directory
frontend_dir = str(BASE_DIR / 'frontend')

@app.route('/')
def index(): return send_from_directory(frontend_dir, 'index.html')

@app.route('/<path:p>')
def static_files(p):
    import os as _os
    fp = _os.path.join(frontend_dir, p)
    return send_from_directory(frontend_dir, p) if _os.path.exists(fp) else send_from_directory(frontend_dir, 'index.html')

def _shutdown(s,f): logger.info("Shutting down..."); sys.exit(0)
signal.signal(signal.SIGTERM, _shutdown)
signal.signal(signal.SIGINT,  _shutdown)

def banner(port):
    print()
    print("  ╔══════════════════════════════════════════════════╗")
    print("  ║     KreditaAI SaaS  v3.0 — Lender Platform      ║")
    print("  ╠══════════════════════════════════════════════════╣")
    print(f"  ║  URL    → http://localhost:{port:<22}║")
    print(f"  ║  API    → http://localhost:{port}/api/v3{'':<15}║")
    print(f"  ║  Health → http://localhost:{port}/api/v3/health{'':<8}║")
    print(f"  ║  Login  → admin@equity.co.ke / Admin@2026{'':<8}║")
    print("  ╠══════════════════════════════════════════════════╣")
    print("  ║  NEW: MFA · Billing · KYB · DPA Compliance      ║")
    print("  ║  NEW: Bias Audit · Workers · CRB Reporting      ║")
    print("  ╚══════════════════════════════════════════════════╝")
    print()

if __name__ == '__main__':
    port = int(os.getenv('PORT', 8000))
    banner(port)
    app.run(host='0.0.0.0', port=port, debug=False, threaded=True, use_reloader=False)
