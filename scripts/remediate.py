"""Propose dependency security bumps; recipes apply the committed list with omnibump.

The planner runs inside Melange, after the recipe's own source preparation, and writes
`plan.json`. `write` turns that plan into the `deps` input of the recipe's
`eudaldgr-labs/bump` step, so every build is a function of the committed recipe.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request


if __package__:
    from .remediation import adapters
else:
    from remediation import adapters


PIPELINE = 'eudaldgr-labs/bump'
PLANNER = 'eudaldgr-labs/remediate-plan'
ECOSYSTEMS = {'go': 'Go', 'rust': 'crates.io', 'js': 'npm', 'npm': 'npm', 'nuget': 'NuGet', 'python': 'PyPI'}
MANIFESTS = {'go': ['go.mod', 'go.sum', 'go.work', 'go.work.sum'],
             'rust': ['Cargo.toml', 'Cargo.lock'],
             'js': ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml'],
             'npm': ['package.json', 'package-lock.json'], 'nuget': [], 'python': []}
LOCKFILES = {'go': 'go.mod', 'rust': 'Cargo.lock', 'js': 'pnpm-lock.yaml', 'npm': 'package-lock.json'}
OUT = Path('out/remediation')
APPS = Path('apps')


class PolicyError(ValueError):
    pass


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def write_json(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def run(*args, cwd=None, codes=(0,)):
    result = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={**os.environ, 'GOTOOLCHAIN': 'local', 'npm_config_ignore_scripts': 'true'},
                            timeout=1200)
    if result.returncode not in codes:
        raise subprocess.CalledProcessError(result.returncode, args, output=result.stdout, stderr=result.stderr)
    if result.stderr:
        print(result.stderr, file=sys.stderr, end='')
    return result.stdout


# Planning: these functions run inside the Melange planner.

def version(value):
    # Stable SemVer only; prereleases and Go pseudo-versions are never proposed.
    match = re.fullmatch(r'v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\+[0-9A-Za-z.-]+)?', value)
    return tuple(map(int, match.groups())) if match else None


# Modules that stay on 0.x by convention while keeping compatibility across minors.
ZERO_MINOR_COMPATIBLE = ('golang.org/x/',)


def allowed(old, new, level, name=''):
    a, b = version(old), version(new)
    zero_minor = name.startswith(ZERO_MINOR_COMPATIBLE)
    return bool(a and b and b > a and (a[:2] == b[:2] if level == 'patch'
                                      else a[0] == b[0] and (a[0] != 0 or a[1] == b[1] or zero_minor)))


def records(report):
    if not isinstance(report, dict) or not isinstance(report.get('results'), list):
        raise ValueError('Invalid OSV report')
    result = {}
    for source in report['results']:
        for entry in source['packages']:
            package = entry['package']
            key = tuple(package.get(k, '') for k in ('ecosystem', 'name', 'version'))
            if key[0] == 'Go' and key[1].startswith(('.', '/')) and not key[2] and not entry.get('vulnerabilities'):
                # A `replace ... => ../path` target is a local module of the source tree, not a dependency.
                continue
            if not all(key):
                raise ValueError(f'Unversioned or unidentified dependency: {package}')
            vulnerabilities = result.setdefault(key, {})
            for vuln in entry.get('vulnerabilities', []):
                if not vuln.get('withdrawn'):
                    vulnerabilities[vuln['id']] = vuln
    if not result:
        raise ValueError('OSV returned no dependency inventory')
    return result


def query(package, target):
    data = encoded({'package': {'ecosystem': package[0], 'name': package[1]}, 'version': target})
    for attempt in range(3):
        try:
            request = urllib.request.Request('https://api.osv.dev/v1/query', data=data,
                                             headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(request, timeout=60) as response:
                result = json.load(response)
            if (not isinstance(result, dict) or set(result) - {'vulns', 'next_page_token'}
                    or not isinstance(result.get('vulns', []), list)
                    or result.get('next_page_token') and not result.get('vulns')):
                raise ValueError('Invalid OSV query response')
            return result
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def select_updates(inventory, level, language):
    """List possible fixes in order. A candidate is only trusted after resolution and rescan."""
    updates, blocked = [], []
    for package, vulns in sorted(inventory.items()):
        if not vulns:
            continue
        candidates, upstream = set(), set()
        for vuln in vulns.values():
            upstream.update(ref['url'] for ref in vuln.get('references', [])
                            if ref.get('type') == 'FIX' and ref.get('url', '').startswith('https://'))
            for affected in vuln.get('affected', []):
                ref = affected.get('package', {})
                if ref.get('name', '').lower() != package[1].lower() or ref.get('ecosystem') != package[0]:
                    continue
                for affected_range in affected.get('ranges', []):
                    if affected_range['type'] in {'SEMVER', 'ECOSYSTEM'}:
                        candidates.update(e['fixed'] for e in affected_range['events'] if 'fixed' in e)
        safe, manual = [], []
        for v in sorted(candidates, key=lambda x: (version(x) or (), x)):
            if (language != 'python' and package[0] == ECOSYSTEMS[language]
                    and allowed(package[2], v, level, package[1])):
                safe.append(v)
            else:
                manual.append(v)
        item = dict(ecosystem=package[0], name=package[1], old=package[2], vulnerabilities=sorted(vulns),
                    aliases=sorted({alias for v in vulns.values() for alias in [v['id'], *v.get('aliases', [])]}),
                    review=manual, upstream=sorted(upstream))
        if safe:
            updates.append(dict(item, candidates=safe))
        else:
            reason = 'No published fix'
            if manual:
                reason = 'Requires manual update or backport'
            if language == 'python':
                reason = 'Vendored Python dependency, update upstream source'
            blocked.append(dict(item, reason=reason))
    return updates, blocked


def validate_graph(before, after, updates, level):
    for ecosystem, name, old in before:
        remaining = [v for e, n, v in after if (e, n) == (ecosystem, name)]
        if remaining and old not in remaining and not any(
                version(old) and version(v) and version(v) >= version(old) for v in remaining):
            raise PolicyError(f'Resolver downgraded dependency: {name}@{old}')
    for ecosystem, name, current in after:
        previous = [v for e, n, v in before if (e, n) == (ecosystem, name)]
        if previous and current not in previous and not any(allowed(v, current, level, name) for v in previous):
            raise PolicyError(f'Resolver changed dependency outside policy: {name}: {previous} -> {current}')
    old_findings = {(e, n, v, ident) for (e, n, v), vulns in before.items() for ident in vulns}
    new_findings = {(e, n, v, ident) for (e, n, v), vulns in after.items() for ident in vulns} - old_findings
    if new_findings:
        raise PolicyError(f'Resolution introduced vulnerable dependencies: {sorted(new_findings)}')
    for update in updates:
        if 'child' in update and (update['ecosystem'], *update['child']) in after:
            raise PolicyError('Parent update retained the vulnerable child')
        resolved = [(key, vulns) for key, vulns in after.items()
                    if key[:2] == (update['ecosystem'], update['name'])]
        if not any(allowed(update['old'], key[2], level, update['name'])
                   and version(key[2]) >= version(update['new']) and not vulns for key, vulns in resolved):
            raise PolicyError(f'Requested fix did not land: {update["name"]}@{update["new"]}')
        if (update['ecosystem'], update['name'], update['old']) in after:
            raise PolicyError(f'Vulnerable version remains installed: {update["name"]}@{update["old"]}')


def pin(update, language):
    """The `deps` line for an update, in the format bump.yaml splits on its last `@`."""
    if language == 'go':
        return f'{update["name"]}@v{update["new"].removeprefix("v")}'
    if language in {'js', 'npm'}:
        # A version selector keeps other installed versions of the same package untouched.
        return f'{update["name"]}@{update["old"]}@{update["new"]}'
    return f'{update["name"]}@{update["new"]}'


def parse_pins(text):
    result = []
    for line in (text or '').splitlines():
        line = line.strip()
        if not line:
            continue
        name, separator, value = line.rpartition('@')
        if not separator or not name or not value:
            raise ValueError(f'Invalid dependency pin: {line}')
        if not version(value) or not re.fullmatch(r'[@A-Za-z0-9_./+~-]+', name):
            raise ValueError(f'Unsupported dependency pin: {line}')
        result.append({'name': name, 'version': value})
    return result


def apply_pins(language, pins, workdir):
    """Replay reviewed floors using the same resolver for builds and proposals."""
    if not pins:
        return
    deps = Path(workdir) / 'deps.json'
    packages = parse_pins('\n'.join(pins))
    if language == 'python':
        raise ValueError('Vendored Python is inventory only')
    if language == 'rust':
        # omnibump collapses requests by crate name. Resolve coexisting lines explicitly.
        import tomllib
        lock = tomllib.loads(Path('Cargo.lock').read_text())['package']
        for spec in packages[:]:
            name, target = spec['name'], spec['version']
            installed = [p['version'] for p in lock if p['name'] == name]
            if len(installed) <= 1:
                continue
            width = 2 if version(target)[0] == 0 else 1
            matches = [v for v in installed if version(v) and version(v)[:width] == version(target)[:width]]
            if not matches:
                raise ValueError(f'No compatible Cargo line for {name}@{target}')
            for v in matches:
                if version(v) < version(target):
                    run('cargo', 'update', '-p', f'{name}@{v}', '--precise', target)
            packages.remove(spec)
        if not packages:
            return
    write_json(deps, {'packages': packages})
    if language == 'go':
        run('omnibump', '--language', 'go', '--deps', str(deps), '--tidy')
    elif language == 'rust':
        run('omnibump', '--language', 'rust', '--deps', str(deps), '--fail-on-unapplied-pins')
    elif language == 'nuget':
        adapters.nuget_bump(packages)
    elif language == 'npm':
        run('omnibump', '--language', 'js', '--manager', 'npm', '--deps', str(deps))
        run('npm', 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund')
    elif language == 'js':
        release = version(run('pnpm', '--version').strip())
        if not release:
            raise ValueError('Cannot identify pnpm version')
        if release[0] >= 11:
            adapters.pnpm_workspace(packages)
        else:
            run('omnibump', '--language', 'js', '--manager', 'pnpm', '--deps', str(deps))
        run('pnpm', 'install', '--lockfile-only', '--ignore-scripts', '--no-frozen-lockfile')
    if language in ('npm', 'js'):
        adapters.check_js_lock(language, packages)


def roots(language):
    result = [Path('.')]
    if language == 'go' and Path('go.work').exists():
        workspace = json.loads(run('go', 'work', 'edit', '-json'))
        result = [Path(p['DiskPath']) for p in workspace['Use']]
    for root in result:
        root.resolve().relative_to(Path.cwd().resolve())
        if root.is_symlink():
            raise ValueError('Symlink project root')
    return sorted(set(result))


def manifests(language, project_roots):
    paths = {str(root / name) for root in project_roots for name in MANIFESTS[language]}
    if language == 'go':
        paths.update(['go.work', 'go.work.sum'])
    if language == 'rust':
        paths.update(str(p) for p in Path('.').rglob('Cargo.toml') if '.git' not in p.parts)
    if language == 'nuget':
        paths.update(str(p) for p in Path('src').rglob('*.csproj'))
    return sorted(paths)


def snapshot(paths):
    result = {}
    for name in paths:
        path = Path(name)
        path.resolve().relative_to(Path.cwd().resolve())
        if path.is_symlink():
            raise ValueError(f'Symlink manifest: {name}')
        result[name] = path.read_bytes() if path.exists() else None
    return result


def restore(files):
    for name, content in files.items():
        if content is None:
            Path(name).unlink(missing_ok=True)
        else:
            Path(name).write_bytes(content)


def scan(language, project_roots, output, workdir):
    args = ['osv-scanner', 'scan', 'source', '--all-packages', '--all-vulns', '--no-call-analysis=go,rust',
            '--no-ignore', '--format=json', '--output-file', str(output)]
    # An empty config prevents upstream ignore lists from hiding dependencies.
    config = Path(workdir) / 'empty.toml'
    config.write_text('')
    args.extend(['--config', str(config)])
    if language == 'nuget':
        locks = adapters.nuget_locks(run)
    elif language == 'python':
        lock, unknown = adapters.vendored_python(Path('.'), workdir)
        locks = [lock]
        write_json(Path(workdir) / 'unknown.json', unknown)
    else:
        locks = [root / LOCKFILES[language] for root in project_roots]
    for lock in locks:
        args.extend(['--lockfile', str(lock)])
    run(*args, codes=(0, 1))
    report = json.loads(Path(output).read_text())
    if language == 'nuget':
        # OSV includes unversioned ProjectReference rows alongside registry packages.
        projects = {name.lower() for lock in locks
                    for deps in json.loads(lock.read_text())['dependencies'].values()
                    for name, metadata in deps.items() if metadata['type'].lower() == 'project'}
        for source in report['results']:
            source['packages'] = [row for row in source['packages'] if row['package'].get('version')
                                  or row['package']['name'].lower() not in projects or row.get('vulnerabilities')]
        write_json(output, report)
    records(report)
    return report


def tail(error, size=600):
    text = ((error.stderr or '') + (error.output or '')).strip()
    return text[-size:] or str(error)


def first_line(text):
    return text.strip().splitlines()[0] if text.strip() else ''


def tool_version(text):
    # omnibump prints a banner before its build metadata.
    match = re.search(r'^GitVersion:\s*(\S+)', text, re.M)
    return match[1] if match else first_line(text)


def read_pins(helper):
    contents = (helper / 'pins.txt').read_text()
    parse_pins(contents)
    return [line.strip() for line in contents.splitlines() if line.strip()]


def applicable(pins, inventory, language):
    """Keep live security floors even when a proposal or the scanner's advice changes."""
    retained = []
    for pin_text in pins:
        spec = parse_pins(pin_text)[0]
        name, floor = spec['name'], version(spec['version'])
        selector = None
        if language in ('js', 'npm') and '@' in name[1:]:
            name, selector = name.rsplit('@', 1)
        for ecosystem, dep, installed in inventory:
            if ecosystem != ECOSYSTEMS[language] or dep.lower() != name.lower():
                continue
            if selector and selector != installed:
                continue
            old = version(installed)
            if language == 'rust' and old and (old[0] != floor[0] or old[0] == 0 and old[:2] != floor[:2]):
                continue
            if not old or old < floor:
                retained.append(pin_text)
                break
    return retained


def merge_pins(existing, updates, language):
    def key(text):
        name, _, target = text.rpartition('@')
        v = version(target)
        if language == 'rust':
            return name, v[:1] if v[0] else v[:2]
        return name, ()
    merged = {key(p): p for p in existing}
    for update in updates:
        p = pin(update, language)
        previous = merged.get(key(p))
        if not previous or version(p.rsplit('@', 1)[1]) > version(previous.rsplit('@', 1)[1]):
            merged[key(p)] = p
    return sorted(merged.values())


def npm_parents(item, language, level):
    """Try compatible direct parents when the child needs a breaking upgrade."""
    import urllib.parse
    for name, old in adapters.parents(language, item['name'], item['old']):
        if not version(old):
            continue
        url = 'https://registry.npmjs.org/' + urllib.parse.quote(name, safe='')
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                metadata = json.load(response)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                continue
            raise
        releases = sorted((v for v in metadata['versions'] if allowed(old, v, level, name)), key=version)
        # Limit the search to the newest patch and newest allowed minor of each parent.
        choices = [v for v in releases if allowed(old, v, 'patch')][-1:] + releases[-1:]
        for v in dict.fromkeys(choices):
            yield dict(item, name=name, old=old, new=v, child=[item['name'], item['old']])


def create_plan(language, level, modroot):
    helper = Path('.remediation').resolve()
    out = helper / 'results' / language
    out.mkdir(parents=True, exist_ok=True)
    try:
        commit = run('git', 'rev-parse', 'HEAD').strip()
    except (OSError, subprocess.CalledProcessError):
        commit = None
    os.chdir(modroot)
    project_roots = roots(language)
    original = snapshot(manifests(language, project_roots))

    def inventory(name):
        return records(scan(language, project_roots, out / name, out))

    pristine = inventory('scan-before.json')
    seed = applicable(read_pins(helper), pristine, language)
    # A replay error must never turn into a PR which silently removes existing pins.
    if seed:
        apply_pins(language, seed, out)
        before = inventory('scan-pinned.json')
        restore(original)
    else:
        before = pristine
    proposals, blocked = select_updates(before, level, language)
    accepted, remaining, failed = [], [], {}
    current = before
    checked = {}

    def clean(item):
        key = (item['ecosystem'], item['name'], item['new'])
        if key not in checked:
            response = query(key, key[2])
            checked[key] = not response.get('next_page_token') and not any(
                not v.get('withdrawn') for v in response.get('vulns', []))
        return checked[key]

    def attempt(changes):
        nonlocal current
        pins = merge_pins(seed, accepted + changes, language)
        restore(original)
        try:
            apply_pins(language, pins, out)
        except subprocess.CalledProcessError as error:
            reason = 'Resolution failed: ' + tail(error)
        except ValueError as error:
            reason = str(error)
        else:
            # Scan failures (including network errors) always abort the plan.
            trial = inventory('scan-candidate.json')
            try:
                validate_graph(before, trial, accepted + changes, level)
            except PolicyError as error:
                reason = str(error)
            else:
                accepted.extend(changes)
                current = trial
                return True
        for change in changes:
            failed[tuple(change.get('child', [change['name'], change['old']]))] = reason
        return False

    for proposal in proposals:
        key = proposal['ecosystem'], proposal['name'], proposal['old']
        if key not in current:
            continue
        choices = []
        for target in proposal['candidates']:
            change = dict(proposal, new=target)
            if clean(change):
                choices.append(change)
                if attempt([change]):
                    break
        else:
            if choices:
                remaining.append(choices[0])
            else:
                blocked.append(dict(proposal, reason='Candidate still affected'))

    # Retry related failures together. Bound the number of extra solver runs.
    remaining = [u for u in remaining if (u['ecosystem'], u['name'], u['old']) in current]
    if len(remaining) > 1:
        if not attempt(remaining):
            for i, first in enumerate(remaining[:5]):
                for second in remaining[i+1:5]:
                    if all((u['ecosystem'], u['name'], u['old']) in current for u in (first, second)):
                        attempt([first, second])
    for change in remaining:
        blocked.append(dict(change, reason=failed[change['name'], change['old']]))
    restore(original)
    if language in {'js', 'npm'}:
        budget = 20
        for item in blocked:
            if not budget:
                break
            if (item['ecosystem'], item['name'], item['old']) not in current:
                continue
            restore(original)
            for parent in npm_parents(item, language, level):
                if not budget:
                    break
                budget -= 1
                if clean(parent) and attempt([parent]):
                    break
            item['reason'] = failed.get((item['name'], item['old']), item['reason'])

    restore(original)
    pins = merge_pins(seed, accepted, language)
    apply_pins(language, pins, out)
    after = inventory('scan-after.json')
    validate_graph(before, after, accepted, level)
    reachable = adapters.go_reachability(run, out / 'go.json') if language == 'go' else None
    restore(original)
    blocked = [item for item in blocked if after.get((item['ecosystem'], item['name'], item['old']))]
    plan = dict(schema=2, language=language, policy=level, modroot=modroot, source=commit, deps=pins,
                reachable=reachable, updates=accepted, blocked=sorted(blocked, key=lambda b: (b['name'], b['old'])),
                unidentified=json.loads((out / 'unknown.json').read_text()) if language == 'python' else [],
                reports={name: digest((out / name).read_bytes()) for name in ['scan-before.json', 'scan-after.json']},
                tools={'osv-scanner': first_line(run('osv-scanner', '--version')),
                       'omnibump': tool_version(run('omnibump', 'version'))})
    write_json(out / 'plan.json', plan)
    print(f'Remediation: {len(pins)} pins, {len(blocked)} pending ({level} policy)')


# Host side: preparing the planner, reading its result and editing the recipe.

def load_plan(path):
    plan = json.loads(Path(path).read_text())
    if (plan.get('schema') != 2 or plan.get('language') not in ECOSYSTEMS
            or plan.get('policy') not in {'patch', 'minor'} or not isinstance(plan.get('deps'), list)):
        raise ValueError('Invalid remediation plan')
    parse_pins('\n'.join(plan['deps']))
    return plan


def check_name(name):
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', name) or name == 'out':
        raise ValueError('Expected a top-level package directory')


def recipe(name):
    import yaml
    check_name(name)
    config = yaml.safe_load((APPS / name / 'melange.yaml').read_text())
    steps = [(i, p) for i, p in enumerate(config['pipeline']) if p.get('uses') == PIPELINE]
    languages = [step.get('with', {}).get('language') for _, step in steps]
    if len(set(languages)) != len(languages) or set(languages) - ECOSYSTEMS.keys():
        raise ValueError(f'{name}: expected one bump per ecosystem: {languages}')
    return config, steps


def stage_source(name, context):
    check_name(name)
    shutil.rmtree(context, ignore_errors=True)
    shutil.copytree(APPS / name, context)
    helper = context / '.remediation'
    helper.mkdir()
    shutil.copy2(__file__, helper / 'engine.py')
    shutil.copytree(Path(__file__).parent / 'remediation', helper / 'remediation',
                    ignore=shutil.ignore_patterns('__pycache__'))


def opted(root=Path('.'), base=None):
    names = sorted(p.parent.name for p in (root / APPS).glob('*/melange.yaml') if recipe(p.parent.name)[1])
    if base:
        changed = {Path(f).parts[1] for f in run('git', 'diff', '--name-only', f'{base}...HEAD').splitlines()
                   if f and len(Path(f).parts) > 2 and Path(f).parts[0] == 'apps'}
        names = [n for n in names if n in changed]
    return names


def prepare_plan(name, arch):
    import yaml
    if arch not in {'x86_64', 'aarch64'}:
        raise ValueError(f'Unsupported architecture: {arch}')
    config, steps = recipe(name)
    if not steps:
        raise ValueError(f'{name} has no {PIPELINE} step')
    destination = OUT / name
    context = destination / 'planner-context'
    stage_source(name, context)
    for key in ['test', 'subpackages', 'update']:
        config.pop(key, None)
    config['package'].pop('dependencies', None)
    config['pipeline'] = config['pipeline'][:steps[-1][0]+1]
    languages = set()
    for index, bump in steps:
        inputs = bump['with']
        lang = inputs['language']
        languages.add(lang)
        (destination / lang / 'plan.json').unlink(missing_ok=True)
        config['pipeline'][index] = {'uses': PLANNER, 'with': inputs}
    go_packages = sorted({p.get('with', {}).get('go-package', 'go') for p in recipe(name)[0]['pipeline'] if p.get('uses') == 'go/build'})
    config['pipeline'].append({'runs': 'mkdir -p "${{targets.destdir}}/usr/share/remediation"\n'
                                'cp -r .remediation/results/. "${{targets.destdir}}/usr/share/remediation/"'})
    packages = config.setdefault('environment', {}).setdefault('contents', {}).setdefault('packages', [])
    if 'go' in languages:
        packages.extend(go_packages or ['go'])
        packages.append('govulncheck')
    if 'rust' in languages:
        packages.append('rust')
    config['environment'].get('environment', {}).pop('GOFLAGS', None)
    (context / 'plan.yaml').write_text(yaml.safe_dump(config, sort_keys=False))
    return str(context)


def extract_plan(name, arch):
    destination = OUT / name
    package = recipe(name)[0]['package']
    filename = f'{package["name"]}-{package["version"]}-r{package.get("epoch", 0)}.apk'
    with tarfile.open(destination / 'packages' / arch / filename, 'r:gz', ignore_zeros=True) as archive:
        for _, step in recipe(name)[1]:
            lang = step['with']['language']
            folder = destination / lang
            folder.mkdir(exist_ok=True)
            for item in ['plan.json', 'scan-before.json', 'scan-after.json']:
                (folder / item).write_bytes(archive.extractfile(f'usr/share/remediation/{lang}/{item}').read())
            plan = load_plan(folder / 'plan.json')
            if plan['language'] != lang or plan['policy'] != step['with'].get('policy', 'patch'):
                raise ValueError('Planner metadata mismatch')
            for item in ['scan-before.json', 'scan-after.json']:
                if digest((folder / item).read_bytes()) != plan['reports'][item]:
                    raise ValueError(f'Invalid report: {item}')


def set_deps(text, pins, position=0):
    """Rewrite the `deps` input of the bump step, preserving the rest of the file byte for byte."""
    lines = text.splitlines(keepends=True)
    start = [i for i, line in enumerate(lines) if re.fullmatch(r'\s*- uses: ' + re.escape(PIPELINE) + r'\s*', line)][position]
    indent = len(lines[start]) - len(lines[start].lstrip())

    def depth(line):
        return len(line) - len(line.lstrip()) if line.strip() else None

    end = next((i for i in range(start + 1, len(lines)) if depth(lines[i]) is not None and depth(lines[i]) <= indent), len(lines))
    key = next((i for i in range(start + 1, end) if re.match(r'\s*deps:', lines[i])), None)
    if key is None:
        raise ValueError(f'The {PIPELINE} step needs a `deps:` input, for example deps: ""')
    key_indent = depth(lines[key])
    stop = next((i for i in range(key + 1, end) if depth(lines[i]) is not None and depth(lines[i]) <= key_indent), end)
    while stop > key + 1 and not lines[stop - 1].strip():
        stop -= 1
    prefix = ' ' * key_indent
    block = [f'{prefix}deps: ""\n'] if not pins else [f'{prefix}deps: |-\n', *[f'{prefix}  {p}\n' for p in pins]]
    return ''.join(lines[:key] + block + lines[stop:])


def bump_epoch(text):
    updated, count = re.subn(r'(?m)^(\s+epoch:[ \t]*)(\d+)', lambda m: f'{m[1]}{int(m[2]) + 1}', text, count=1)
    if not count:
        raise ValueError('Recipe has no epoch')
    return updated


def released(name, base):
    """Whether the current package version and epoch already exist on the base branch."""
    import yaml
    try:
        previous = yaml.safe_load(run('git', 'show', f'{base}:apps/{name}/melange.yaml'))['package']
    except (subprocess.CalledProcessError, TypeError, KeyError):
        return False
    current = recipe(name)[0]['package']
    return (str(previous['version']), previous.get('epoch', 0)) == (str(current['version']), current.get('epoch', 0))


def cell(value):
    return str(value).replace('|', '\\|').replace('\n', ' ')


def summary(name, plan):
    package = recipe(name)[0]['package']
    lines = [f'## Dependency security bumps for `{name}`', '',
             f'`{package["name"]}` {package["version"]} — {plan["language"]}, `{plan["policy"]}` policy'
             + (f', upstream commit `{plan["source"][:12]}`' if plan.get('source') else '') + '.', '']
    if plan['updates']:
        lines += ['| Dependency | From | To | Advisories |', '| --- | --- | --- | --- |']
        lines += [f'| `{cell(u["name"])}` | {cell(u["old"])} | {cell(u["new"])} | {cell(", ".join(u["vulnerabilities"]))} |'
                  for u in plan['updates']]
    else:
        lines.append('No new compatible update.')
    if plan['deps']:
        lines.append('Final pins: ' + ', '.join(f'`{cell(pin)}`' for pin in plan['deps']))
    if plan.get('unidentified'):
        lines.append('Unidentified vendored modules: ' + ', '.join(map(cell, plan['unidentified'])))
    if plan.get('reachable') is not None:
        lines.append('Go source call paths: ' + (', '.join(plan['reachable']) or 'none reported'))
    if plan['blocked']:
        lines += ['', '### Pending', '', '| Dependency | Version | Advisories | Reason |', '| --- | --- | --- | --- |']
        lines += [f'| `{cell(b["name"])}` | {cell(b["old"])} | {cell(", ".join(b["vulnerabilities"]))} | {cell(b["reason"][:300])} |'
                  for b in plan['blocked']]
    for item in plan['blocked']:
        manual = ', '.join(map(cell, item.get('review', [])))
        links = ', '.join(map(cell, item.get('upstream', [])[:2]))
        if manual or links:
            lines.append(f"- Review {cell(item['name'])} manually. Other releases: {manual or 'none'}. Upstream fixes: {links or 'none'}.")
    lines += ['', f'Generated by `just remediate {name}`. The build replays committed pins. '
              'Remaining findings require review.', '']
    return '\n'.join(lines)


def write(name, base):
    import yaml
    steps = recipe(name)[1]
    path = APPS / name / 'melange.yaml'
    text = updated = path.read_text()
    plans = []
    for pos, (_, step) in enumerate(steps):
        lang = step['with']['language']
        plan = load_plan(OUT / name / lang / 'plan.json')
        if plan['language'] != lang:
            raise ValueError('Mismatched plan')
        plans.append(plan)
        updated = set_deps(updated, plan['deps'], pos)
    if updated != text and released(name, base):
        updated = bump_epoch(updated)
    parsed = yaml.safe_load(updated)
    for (index, _), plan in zip(steps, plans, strict=True):
        if parsed['pipeline'][index]['with']['deps'] != '\n'.join(plan['deps']):
            raise ValueError('Rewritten recipe does not contain the planned pins')
    if updated != text:
        path.write_text(updated)
    (OUT / name / 'pr.md').write_text('\n'.join(summary(name, plan) for plan in plans))
    print(f'{name}: {"updated" if updated != text else "unchanged"}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['plan', 'prepare-plan', 'extract', 'write', 'opted', 'stage-source', 'apply'])
    parser.add_argument('name', nargs='?')
    parser.add_argument('arch', nargs='?', default='aarch64')
    parser.add_argument('--language', choices=ECOSYSTEMS)
    parser.add_argument('--policy', choices=['patch', 'minor'], default='patch')
    parser.add_argument('--modroot', default='.')
    parser.add_argument('--base', default=os.environ.get('REMEDIATION_BASE', 'origin/main'))
    parser.add_argument('--changed', action='store_true', help='opted: only recipes changed since --base')
    args = parser.parse_args()
    if args.command == 'stage-source':
        destination = OUT / args.name / 'build-context'
        stage_source(args.name, destination)
        print(destination)
    elif args.command == 'apply':
        helper = Path('.remediation').resolve()
        os.chdir(args.modroot)
        apply_pins(args.language, read_pins(helper), helper)
    elif args.command == 'plan':
        create_plan(args.language, args.policy, args.modroot)
    elif args.command == 'prepare-plan':
        print(prepare_plan(args.name, args.arch))
    elif args.command == 'extract':
        extract_plan(args.name, args.arch)
    elif args.command == 'write':
        write(args.name, args.base)
    else:
        names = opted(base=args.base if args.changed else None)
        print(json.dumps(names))
        if os.environ.get('GITHUB_OUTPUT'):
            with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
                output.write(f'packages={json.dumps(names)}\n')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            print(tail(error, 3000), file=sys.stderr)
        raise SystemExit(f'Remediation failed: {error}') from error
