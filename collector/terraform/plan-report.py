#!/usr/bin/env python3
"""Report Terraform plan metadata and bounded, value-free diagnostics."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

# Provider diagnostics may contain arbitrary values even in their summary. Preserve
# common diagnostic words, but never echo unknown tokens supplied by a provider.
WORDS = set('error warning failed failure invalid missing unsupported unexpected could cannot unable to create creating update updating delete deleting read reading get getting list listing set setting the a an of for from in on with at is was not no resource resources provider configuration argument attribute value type required already exists permission denied access authentication authorization timeout exceeded request response quota limit service api project repository registry state plan apply change changes conflict unavailable internal operation while and or must be have has as by into during'.split())
IDENTIFIER = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
INDEX = r'\[(?:"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"|[0-9]+)\]'
ADDRESS = re.compile(rf'^[A-Za-z_][A-Za-z0-9_]*(?:{INDEX})?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:{INDEX})?)*$')
INDEX_PATTERN = re.compile(INDEX)


def address(value):
    if not isinstance(value, str) or not ADDRESS.fullmatch(value):
        return '<redacted>'
    def label(match):
        digest = hashlib.sha256(match.group(0).encode('utf-8')).hexdigest()[:16]
        return f'[<key:{digest}>]'
    return INDEX_PATTERN.sub(label, value)


def action(actions):
    if actions in (['delete', 'create'], ['create', 'delete']):
        return 'replace'
    if len(actions) == 1 and actions[0] in ('create', 'update', 'delete'):
        return actions[0]
    return None


def changes(plan):
    lines = []
    for resource in plan.get('resource_changes', []):
        change = resource.get('change', {})
        kind = action(change.get('actions', []))
        if not kind:
            continue
        line = f"change: {address(resource.get('address'))} {kind}"
        if kind in ('update', 'replace'):
            before, after = change.get('before'), change.get('after')
            if isinstance(before, dict) and isinstance(after, dict):
                keys = sorted(k for k in before.keys() | after.keys() if IDENTIFIER.fullmatch(k) and before.get(k) != after.get(k))
                if keys:
                    line += ' attributes=' + ','.join(keys)
        lines.append(line)
    for name, change in sorted(plan.get('output_changes', {}).items()):
        kind = action(change.get('actions', []))
        if kind:
            lines.append(f"output: {name if IDENTIFIER.fullmatch(name) else '<redacted>'} {kind}")
    return lines or ['no changes']


def diagnostics(path):
    lines = []
    for line in path.read_text(errors='replace').splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        diag = entry.get('diagnostic') if isinstance(entry, dict) else None
        if not isinstance(diag, dict):
            continue
        severity = diag.get('severity', 'error')
        severity = severity if severity in ('error', 'warning') else 'error'
        summary = diag.get('summary', '')
        if not isinstance(summary, str):
            summary = ''
        for key, replacement in (('METRICS_GCP_PROJECT_NUMBER', '<project-number>'), ('METRICS_GCP_PROJECT', '<project>')):
            value = os.environ.get(key, '')
            if value:
                summary = summary.replace(value, replacement)
        # Quoted fragments, URLs, and non-whitelisted tokens may contain secrets.
        summary = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'|https?://\S+', '<redacted>', summary)
        tokens = re.findall(r'<project-number>|<project>|<redacted>|[A-Za-z0-9_@./:-]+|[^\w\s]', summary)
        safe = [t if t in ('<project>', '<project-number>', '<redacted>') or t.lower() in WORDS or t in (':', ',', '.', '(', ')') else '<redacted>' for t in tokens]
        text = ' '.join(safe) or 'Terraform diagnostic'
        addr = diag.get('address')
        if addr:
            text += f' [at {address(addr)}]'
        lines.append(f'{severity}: {text}'[:300])
    return lines or ['error: Terraform failed without a readable diagnostic']


def show_error(path):
    # Terraform show emits human-readable stderr, not the JSON event stream.
    # Classify it without reproducing any provider or plan-supplied text.
    with path.open('rb') as stream:
        text = stream.read(65536).decode('utf-8', errors='replace').lower()
    categories = (
        (('failed to load plugin schemas', 'failed to load provider schemas', 'inconsistent dependency lock file'), 'provider schema or dependency'),
        (('unsupported state file format', 'unsupported plan file format', 'plan file was created by terraform', 'different version of terraform'), 'Terraform version or format'),
        (('permission denied', 'access denied', 'unauthorized'), 'permission'),
        (('failed to read', 'no such file or directory', 'cannot read'), 'file read'),
    )
    category = next((name for patterns, name in categories if any(p in text for p in patterns)), 'unclassified')
    return [f'error: Terraform plan inspection failed ({category})']


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ('changes', 'diagnostics', 'show-error'):
        raise SystemExit('usage: plan-report.py {changes|diagnostics|show-error} FILE')
    path = Path(sys.argv[2])
    try:
        result = changes(json.loads(path.read_text())) if sys.argv[1] == 'changes' else (diagnostics(path) if sys.argv[1] == 'diagnostics' else show_error(path))
    except (OSError, ValueError, TypeError, AttributeError):
        raise SystemExit('Could not read Terraform report input')
    print('\n'.join(result))


if __name__ == '__main__':
    main()
