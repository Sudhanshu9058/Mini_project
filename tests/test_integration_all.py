import json
import sys
from pathlib import Path

root_dir = Path(__file__).resolve().parent.parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

# Health
r = client.get('/health')
assert r.status_code == 200, r.text
print('GET /health: OK', r.json())

# Checks
r = client.get('/checks')
assert r.status_code == 200
print('GET /checks: OK, count =', len(r.json()))

# Rules
r = client.get('/rules')
assert r.status_code == 200
print('GET /rules: OK, count =', len(r.json()))

# OWASP
r = client.get('/owasp')
assert r.status_code == 200
print('GET /owasp: OK, categories =', len(r.json()))

# Lessons
r = client.get('/lessons')
assert r.status_code == 200
print('GET /lessons: OK, count =', len(r.json()))

# Hindi
r = client.get('/i18n/hi')
assert r.status_code == 200
print('GET /i18n/hi: OK, count =', len(r.json()))

# Benchmark
r = client.get('/benchmark')
assert r.status_code == 200
print('GET /benchmark: OK', r.json())

# Starter pack
r = client.get('/starter-pack.zip')
assert r.status_code == 200 and len(r.content) > 500
print('GET /starter-pack.zip: OK, size =', len(r.content))

# Scan Paste
files = {
    'app.py': 'from flask import Flask, request\napp = Flask(__name__)\n@app.route(\'/search\')\ndef search():\n    return \'Results: \' + request.args.get(\'q\')\n',
    'config.py': 'SECRET_KEY = \'insecure_secret_12345\'\nDEBUG = True\n'
}
r = client.post('/scan/paste', json={'project_name': 'TestPaste', 'consent': True, 'files': files, 'use_gemini': False})
assert r.status_code == 200, r.text
scan = r.json()
scan_id = scan['scan_id']
print('POST /scan/paste: OK, score =', scan['score'], 'findings =', len(scan['findings']))

# Attack paths
r = client.get(f'/scan/{scan_id}/attack-paths')
assert r.status_code == 200
print('GET /scan/id/attack-paths: OK')

# Patch
r = client.get(f'/scan/{scan_id}/patch')
assert r.status_code == 200
print('GET /scan/id/patch: OK')

# Remediation plan
r = client.get(f'/scan/{scan_id}/plan')
assert r.status_code == 200
print('GET /scan/id/plan: OK')

# WhatIf
r = client.post(f'/scan/{scan_id}/whatif', json={'fix_ids': [f['id'] for f in scan['findings'][:1]]})
assert r.status_code == 200
print('POST /scan/id/whatif: OK', r.json())

# Badge SVG
r = client.get(f'/badge/{scan_id}.svg')
assert r.status_code == 200 and '<svg' in r.text
print('GET /badge/id.svg: OK')

# Report formats: md, html, pdf, sarif
for fmt in ['md', 'html', 'pdf', 'sarif']:
    r = client.get(f'/report/{scan_id}?format={fmt}')
    assert r.status_code == 200
    print(f'GET /report/id?format={fmt}: OK, size = {len(r.content)}')

print('\nALL FASTAPI ENDPOINTS TESTED AND WORKING PERFECTLY!')
