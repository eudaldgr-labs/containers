"""Compare scans of a published digest and a candidate using the same databases."""
import json
import os
from pathlib import Path
import re
import sys

from ..remediate import applicable, ECOSYSTEMS, recipe


def load(path):
    return json.loads(Path(path).read_text())


def matches(report):
    if not isinstance(report.get('matches'), list):
        raise ValueError('Missing Grype matches')
    for match in report['matches']:
        artifact = match['artifact']
        for advisory in match.get('vulnerabilities') or [match['vulnerability']]:
            yield artifact, advisory


def grype(report):
    return {(a['type'], a['name'], a['version'], v['id']): v['severity'].upper()
            for a, v in matches(report)}


def trivy(report):
    rows = {}
    if not report.get('runs'):
        raise ValueError('Missing Trivy SARIF runs')
    for run in report['runs']:
        for result in run['results']:
            message = result['message']['text']
            if 'Vulnerability ' not in message and not result['ruleId'].startswith(('CVE-', 'GHSA-', 'GO-')):
                continue  # Non-vulnerability scanners such as secret detection.
            fields = dict(re.findall(r'^(Package|Installed Version|Severity): (.+)$', message, re.M))
            rows['trivy', fields['Package'], fields['Installed Version'], result['ruleId']] = fields['Severity'].upper()
    return rows


def compare(before, after):
    critical = {'HIGH', 'CRITICAL'}
    return dict(removed=sorted(before.keys() - after.keys()), added=sorted(after.keys() - before.keys()),
                retained=sorted(before.keys() & after.keys()),
                violations=sorted(k for k, s in after.items() if s in critical and
                                  (before.get(k) not in critical or s == 'CRITICAL' and before[k] == 'HIGH')))


def missed_floors(steps, findings):
    types = {'go': 'go-module', 'nuget': 'dotnet', 'rust': 'rust-crate', 'js': 'npm', 'npm': 'npm'}
    missed = []
    for _, step in steps:
        inputs = step['with']
        lang = inputs['language']
        pins = (inputs.get('deps') or '').splitlines()
        inventory = {(ECOSYSTEMS[lang], name, v) for kind, name, v, _ in findings if kind == types.get(lang)}
        missed.extend(applicable(pins, inventory, lang))
    return sorted(missed)


def verify(name, arch, directory, reference):
    prefix = f'{name}-{arch}'
    candidate = load(f'cve-report-{prefix}.json')
    baseline = load(directory / 'grype.json')
    if not candidate['descriptor']['db']['status']['valid'] or not baseline['descriptor']['db']['status']['valid']:
        raise ValueError('Invalid Grype database')
    if candidate['descriptor']['db']['status']['built'] != baseline['descriptor']['db']['status']['built']:
        raise ValueError('Grype database changed during comparison')
    scans = {'Grype': (grype(baseline), grype(candidate)),
             'Trivy': (trivy(load(directory / 'trivy.sarif')), trivy(load(f'trivy-{prefix}.sarif')))}
    missed = missed_floors(recipe(name)[1], scans['Grype'][1])
    results = {'baseline': reference, 'scanners': {}, 'missed_floors': missed}
    lines = [f'### {name} · {arch}', f'Compared with {reference}', '',
             '| Scanner | Before | After | Removed | Added | New high or critical |',
             '|---|---:|---:|---:|---:|---:|']
    for tool, (before, after) in scans.items():
        delta = compare(before, after)
        results['scanners'][tool] = delta
        lines.append(f"| {tool} | {len(before)} | {len(after)} | {len(delta['removed'])} | "
                     f"{len(delta['added'])} | {len(delta['violations'])} |")
    for tool, delta in results['scanners'].items():
        for key in ('violations', 'removed', 'added'):
            if delta[key]:
                lines.extend(['', f'**{tool} {key}**', ''])
                lines.extend(f'- {ident} · {package}@{version}' for _, package, version, ident in delta[key][:50])
    if missed:
        lines.extend(['', '**Findings below committed floors**', *[f'- {pin}' for pin in missed]])
    (directory / 'comparison.json').write_text(json.dumps(results, indent=2))
    report = '\n'.join(lines) + '\n'
    print(report)
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
            summary.write(report)
    if missed:
        sys.exit('Candidate retains findings below committed security floors. See comparison.json.')
    if any(d['violations'] for d in results['scanners'].values()):
        sys.exit('Candidate introduced high or critical findings. See comparison.json.')


if __name__ == '__main__':
    verify(sys.argv[1], sys.argv[2], Path(sys.argv[3]), sys.argv[4])
