#!/bin/bash
set -e
cd "$(dirname "$0")/.."
MODE=${1:-dev}
[ -f config/.env ] && export $(grep -v '^#' config/.env | xargs)
python3 --version > /dev/null 2>&1 || { echo "Python 3 required"; exit 1; }
python3 -c "import flask" 2>/dev/null || { echo "Run: pip install flask"; exit 1; }
mkdir -p logs uploads database
python3 -c "
import sys; sys.path.insert(0,'.')
from database.db import init_db, seed_demo_data, get_db
from backend.app import hash_password
init_db(); seed_demo_data()
with get_db() as db: db.execute('UPDATE lender_users SET password_hash=? WHERE email=?',(hash_password('Admin@2026'),'admin@equity.co.ke'))
" 2>/dev/null
echo "KreditaAI SaaS v3 ready"
[ "$MODE" = "test" ] && python3 tests/test_suite.py 2>/dev/null && exit 0
[ "$MODE" = "prod" ] && exec gunicorn -w 4 -b 0.0.0.0:${PORT:-8000} --timeout 120 main:app
exec python3 main.py
