#!/usr/bin/env python3
"""Capture the nested workload's actual inner exit and output on old Windows."""
import json
import os
from pathlib import Path
import subprocess
import sys

command = [sys.executable, '.matrix-workload.py', 'nested_overlay']
result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace')
print(result.stdout, end='')
store = Path(os.environ['MATRIX_INNER_STORE'])
proof = bool(list((store / 'proofs').glob('*.json'))) if (store / 'proofs').exists() else False
job = bool(list((store / 'jobs').glob('*.json'))) if (store / 'jobs').exists() else False
record = {'exit': result.returncode, 'output': result.stdout, 'proof': proof, 'job': job}
path = Path(os.environ['RUNNER_TEMP']) / 'matrix-portable' / 'evidence' / 'nested-unsupported' / (os.environ['GITHUB_ACTION'] + '.json')
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(record), encoding='utf-8')
raise SystemExit(result.returncode)
