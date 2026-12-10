#!/usr/bin/env python3
"""Check real portable macOS pairs and mutate one proof per architecture."""
import copy
import json
from pathlib import Path
import sys

import fixtures
import gate

root = Path(sys.argv[1])
results = {}
for path in root.glob('runner-*/results.json'):
    data = json.loads(path.read_text(encoding='utf-8'))
    results[data['runner']] = data
errors = []
for runner in ('macos-latest', 'macos-15-intel'):
    data = results.get(runner)
    if not data:
        errors.append(f'{runner}: no results artifact')
        print(f'MACOS_PAIR_ERROR {runner}: no results artifact')
        continue
    pairs = data.get('measurements', {})
    missing = []
    count = 0
    for workload in fixtures.WORKLOADS:
        pair = pairs.get(workload, {}).get('nfs', {})
        records = pair.get('records', [])
        count += len(records)
        if not records:
            missing.append(workload)
            print(f'MACOS_PAIR_ERROR {runner}: {workload} / nfs recorded no proof')
            for run in pair.get('runs', []):
                for line in run.get('reason', []) + run.get('replay_reason', []):
                    print(f'MACOS_PAIR_REASON {runner} {workload}: {line}')
    _, failed, _ = gate.inspect(data)
    print(f'MACOS_PAIRS {runner}: pairs={len(pairs)} proofs={count} collector_failures={len(data.get("failures", []))} gate={"FAIL" if failed else "PASS"}')
    if missing or failed or count != len(fixtures.WORKLOADS):
        errors.extend(failed or [f'{runner}: missing proofs'])
        continue
    bad = copy.deepcopy(data)
    workload = fixtures.WORKLOADS[0]
    bad['measurements'][workload]['nfs']['records'][0]['tracer'] = 'deliberately-wrong-overlay'
    _, failures, _ = gate.inspect(bad)
    refusal = next((line for line in failures if 'deliberately-wrong-overlay' in line and runner in line), None)
    if not refusal:
        errors.append(f'{runner}: mutated proof was not refused')
    else:
        print(f'MACOS_NEGATIVE_REFUSAL {refusal}')
if errors:
    raise SystemExit(1)
