"""Public dashboard enrichment. Annotations never remove a finding or waive a check."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import urllib.request

from .compare import matches


def fetch(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)


def resolve(ident):
    try:
        record = fetch(f'https://api.osv.dev/v1/vulns/{ident}')
        cves = [v for v in record.get('aliases', []) if re.fullmatch(r'CVE-\d{4}-\d+', v)]
        if len(cves) == 1 and not record.get('withdrawn'):
            return ident, cves[0]
    except (OSError, ValueError) as error:
        if ident.startswith('GHSA-'):
            try:
                advisory = fetch(f'https://api.github.com/advisories/{ident}')
                cve = advisory.get('cve_id') or ''
                if re.fullmatch(r'CVE-\d{4}-\d+', cve) and not advisory.get('withdrawn_at'):
                    return ident, cve
            except (OSError, ValueError):
                pass
        print(f'Could not verify alias {ident}: {error}', file=sys.stderr)
    return ident, ident


def wolfi(arch):
    packages = defaultdict(set)
    url = f'https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz'
    with urllib.request.urlopen(url, timeout=60) as response, tarfile.open(fileobj=io.BytesIO(response.read()), mode='r:gz', ignore_zeros=True) as archive:
        for member in archive:
            if member.name != 'APKINDEX':
                continue
            for line in archive.extractfile(member):
                if line.startswith(b'P:'):
                    name = line[2:].decode().strip()
                elif line.startswith(b'V:'):
                    packages[name].add(line[2:].decode().strip())
    if not packages:
        raise ValueError(f'No packages in {arch} index')
    return packages


def runtime_status(name, versions, index):
    if not versions:
        return 'No published fix'
    if set(versions) & index.get(name, set()):
        return 'Wolfi update available'
    return 'Check runtime provider'


def vex_note(statements, ref, purl, ident, today):
    if not ref or '@sha256:' not in ref or not purl:
        return None
    for statement in statements:
        if statement['vulnerability']['name'] != ident or statement['status'] != 'not_affected':
            continue
        if not statement.get('impact_statement') or not statement.get('justification'):
            continue
        expiry = date.fromisoformat(statement['expires'])
        if expiry < today:
            continue
        for product in statement['products']:
            if product['@id'] == ref and any(x['@id'] == purl for x in product.get('subcomponents', [])):
                return f"VEX until {expiry}: {statement['impact_statement']}"
    return None


def history(previous, snapshots, today):
    """Only compare complete observations, never turn a missing architecture into a fix."""
    result = {}
    cutoff = today - timedelta(days=30)
    for name in previous.keys() | snapshots.keys():
        records = [r for r in previous.get(name, []) if cutoff <= date.fromisoformat(r['date']) <= today]
        if name in snapshots:
            current = sorted(snapshots[name])
            if not records or records[-1]['date'] != today.isoformat() or records[-1]['findings'] != current:
                records.append(dict(date=today.isoformat(), findings=current))
        if records:
            result[name] = records
    return result


def audit(paths, previous, today, aliases, indices, statements, pending):
    snapshots, coverage, labels = defaultdict(set), defaultdict(set), {}
    for path in paths:
        data = json.loads(path.read_text())
        info = data['provenance']
        app, arch = info['sourceImage'], info['arch']
        coverage[app].add(arch)
        snapshots[app]  # Record a successful scan with zero findings as well.
        for pkg, advisory in matches(data):
            ident = aliases.get(advisory['id'], advisory['id'])
            name, version = pkg['name'], pkg['version']
            versions = advisory.get('fix', {}).get('versions', [])
            key = '|'.join((app, arch, ident, name, version))
            snapshots[app].add('|'.join((ident, name)))
            label = 'Fix published' if versions else 'No published fix'
            if pkg['type'] == 'apk':
                label = runtime_status(name, versions, indices[arch])
            elif (app, name, version) in pending:
                label = pending[app, name, version]
            note = vex_note(statements, info.get('imageRef'), pkg.get('purl'), ident, today)
            labels[key] = f'{arch} · {note}' if note else label
    complete = {app: ids for app, ids in snapshots.items() if coverage[app] == {'x86_64', 'aarch64'}}
    return dict(aliases=aliases, labels=labels, history=history(previous, complete, today))


def main():
    paths = sorted(Path('reports').rglob('cve-report-*.json'))
    archive = Path('reports/history.json')
    previous = json.loads(archive.read_text()) if archive.exists() else {}
    if not paths:
        if not archive.exists():
            sys.exit('No Grype evidence in reports/. Download cve-report-* artifacts from a build run first.')
        Path('reports/audit.json').write_text(json.dumps({'history': history(previous, {}, date.today())}))
        return
    ids = {v['id'] for p in paths for _, v in matches(json.loads(p.read_text()))
           if re.fullmatch(r'GHSA-[a-z0-9-]+|GO-\d{4}-\d+', v['id'])}
    with ThreadPoolExecutor(5) as pool:
        aliases = dict(pool.map(resolve, sorted(ids)))
        indices = dict(zip(['aarch64', 'x86_64'], pool.map(wolfi, ['aarch64', 'x86_64'])))
    statements = [s for p in Path('vex').glob('*.json') for s in json.loads(p.read_text())['statements']]
    pending = {}
    for root in [Path('out/remediation'), Path('reports/plans')]:
        for path in root.rglob('plan.json'):
            if 'planner-context' in path.parts:
                continue
            plan = json.loads(path.read_text())
            app = path.parents[1].name.removeprefix('plan-')
            for item in plan['updates']:
                name, old = item.get('child', [item['name'], item['old']])
                pending[app, name, old] = f"Proposed update of {item['name']} to {item['new']}"
            for item in plan['blocked']:
                if plan['language'] == 'python':
                    label = 'Vendored dependency'
                elif item.get('candidates'):
                    label = 'Resolution blocked'
                elif item.get('review'):
                    label = 'Manual update or backport'
                else:
                    label = 'No published fix'
                pending[app, item['name'], item['old']] = label
    result = audit(paths, previous, date.today(), aliases, indices, statements, pending)
    Path('reports/audit.json').write_text(json.dumps(result, indent=2, sort_keys=True))
    for label in sorted(set(result['labels'].values())):
        print(f"{list(result['labels'].values()).count(label)} platform findings · {label}")


if __name__ == '__main__':
    main()
