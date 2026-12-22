"""Ecosystem-specific manifest operations, shared by Melange planning and replay."""
import ast
import json
import platform
from pathlib import Path
import re
import xml.etree.ElementTree as ET


def nuget_bump(pins):
    """Edit direct references only. Never inject an unscoped reference into every project."""
    wanted = {p['name'].lower(): p['version'] for p in pins}
    found = set()
    for path in sorted(Path('src').rglob('*.csproj')):
        original = path.read_bytes()
        root = ET.fromstring(original)
        changed = False
        for ref in root.iter('PackageReference'):
            name = ref.get('Include', '').lower()
            if name not in wanted:
                continue
            current = ref.get('Version', '')
            target = wanted[name]
            if not all(re.fullmatch(r'\d+\.\d+\.\d+', s) for s in (current, target)):
                raise ValueError(f'Cannot safely pin {name} in {path}')
            found.add(name)
            if tuple(map(int, current.split('.'))) < tuple(map(int, target.split('.'))):
                ref.set('Version', target)
                changed = True
        if changed:
            ET.ElementTree(root).write(path, encoding='utf-8')
    if missing := wanted.keys() - found:
        raise ValueError(f'Update parent of transitive NuGet packages: {sorted(missing)}')


def nuget_locks(run):
    projects = list(Path('src/NzbDrone.Console').glob('*.csproj'))
    if len(projects) != 1:
        raise ValueError('Expected a single application project')
    rid = 'linux-arm64' if platform.machine() in ('aarch64', 'arm64') else 'linux-x64'
    run('dotnet', 'restore', str(projects[0]), '--use-lock-file', '--force-evaluate', f'-p:RuntimeIdentifiers={rid}',
        '-p:NuGetAudit=true', '-p:NuGetAuditMode=all')
    locks = sorted(Path('src').rglob('packages.lock.json'))
    if not locks:
        raise ValueError('NuGet restore produced no lockfiles')
    return locks


def vendored_python(directory, dest):
    """Read version constants without executing vendored application code."""
    known, unknown = {}, []
    names = {'bs4': 'beautifulsoup4', 'dateutil': 'python-dateutil', 'dns': 'dnspython',
             'facebook': 'facebook-sdk', 'jwt': 'PyJWT', 'PIL': 'Pillow', 'yaml': 'PyYAML', 'OpenSSL': 'pyOpenSSL'}
    for module in sorted(directory.iterdir()):
        if not module.is_dir() or module.is_symlink() or module.name.startswith('.'):
            continue
        version = None
        for filename in ['__init__.py', '__version__.py', 'version.py', '_version.py']:
            path = module / filename
            if not path.is_file() or path.is_symlink():
                continue
            try:
                tree = ast.parse(path.read_bytes())
            except SyntaxError:
                continue
            for node in tree.body:
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and any(
                        isinstance(t, ast.Name) and t.id in ('__version__', 'VERSION', 'version') for t in node.targets):
                    if re.fullmatch(r'\d+(?:\.\d+){1,3}', str(node.value.value)):
                        version = node.value.value
            if version:
                break
        if version and re.fullmatch(r'[\w.-]+', module.name):
            known[names.get(module.name, module.name)] = version
        else:
            unknown.append(module.name)
    if not known:
        raise ValueError('Vendored inventory is empty')
    lock = dest / 'requirements.txt'
    lock.write_text(''.join(f'{name}=={v}\n' for name, v in known.items()))
    return lock, unknown


def pnpm_workspace(pins):
    """pnpm 11+ reads overrides from the workspace file, including single-package apps."""
    import yaml
    path = Path('pnpm-workspace.yaml')
    data = (yaml.safe_load(path.read_text()) or {}) if path.exists() else {}
    overrides = data.setdefault('overrides', {})
    for pin in pins:
        overrides[pin['name']] = pin['version']
    path.write_text(yaml.safe_dump(data, sort_keys=False))


def check_js_lock(language, pins):
    """Fail if a committed selector still matches an installed version after replay."""
    if language == 'js':
        import yaml
        packages = yaml.safe_load(Path('pnpm-lock.yaml').read_text())['packages']
        installed = {key.split('(')[0] for key in packages}
    else:
        packages = json.loads(Path('package-lock.json').read_text())['packages']
        installed = {name.split('node_modules/')[-1] + '@' + info['version']
                     for name, info in packages.items() if name and 'version' in info}
    for pin in pins:
        if pin['name'] in installed:
            raise ValueError(f'Unapplied JS selector: {pin["name"]}')


def parents(language, child, old):
    """Return exact direct parents of a vulnerable resolution in the current JS graph."""
    if language == 'npm':
        data = json.loads(Path('package-lock.json').read_text())['packages']
        result = set()
        for path, entry in data.items():
            if not path or child not in entry.get('dependencies', {}):
                continue
            base = path
            while True:
                key = (base + '/' if base else '') + 'node_modules/' + child
                if key in data:
                    if data[key].get('version') == old:
                        result.add((path.split('node_modules/')[-1], entry['version']))
                    break
                if not base:
                    break
                base = base.rpartition('node_modules/')[0].rstrip('/')
        return sorted(result)
    if language == 'js':
        import yaml
        snapshots = yaml.safe_load(Path('pnpm-lock.yaml').read_text()).get('snapshots', {})
        return sorted({key.split('(')[0].rpartition('@')[::2] for key, entry in snapshots.items()
                       if str(entry.get('dependencies', {}).get(child, '')).split('(')[0] == old})
    return []


def go_reachability(run, output):
    """Report source call paths separately from module-level advisories."""
    stream = run('govulncheck', '-json', '-tags=netgo,osusergo,prod', './...')
    output.write_text(stream)
    decoder = json.JSONDecoder()
    calls = set()
    seen_config = False
    while stream.strip():
        stream = stream.lstrip()
        item, end = decoder.raw_decode(stream)
        stream = stream[end:]
        seen_config |= 'config' in item
        finding = item.get('finding')
        if finding and finding.get('trace') and finding['trace'][0].get('function'):
            calls.add(finding['osv'])
    if not seen_config:
        raise ValueError('Missing govulncheck scan metadata')
    return sorted(calls)
