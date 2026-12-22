from contextlib import chdir
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import remediate as r
from scripts.remediation import adapters


class RemediationTests(unittest.TestCase):
    def test_floor_tracks_the_correct_cargo_line(self):
        for name, old, target, resolved in [('rand', '0.8.5', '0.8.6', '0.8.8'),
                                             ('rand', '0.9.2', '0.9.3', '0.9.5'),
                                             ('xxhash-rust', '0.8.15', '0.8.16', '0.8.21')]:
            key = ('crates.io', name)
            change = dict(ecosystem=key[0], name=name, old=old, new=target)
            before = {(*key, old): {'id': {}}, (*key, '0.10.0'): {}}
            after = {(*key, resolved): {}, (*key, '0.10.0'): {}}
            r.validate_graph(before, after, [change], 'minor')
            for invalid in [before, {(*key, '0.10.0'): {}}, {(*key, resolved): {'new': {}}},
                            {(*key, resolved): {}, (*key, old): {}}]:
                with self.assertRaises(r.PolicyError):
                    r.validate_graph(before, invalid, [change], 'minor')

    def test_patch_then_minor(self):
        self.assertFalse(r.allowed('7.0.6', '7.1.1', 'patch'))
        self.assertTrue(r.allowed('7.0.6', '7.1.1', 'minor'))
        self.assertFalse(r.allowed('7.0.6', '8.0.0', 'minor'))
        self.assertFalse(r.allowed('0.2.1', '0.3.0', 'minor'))
        self.assertTrue(r.allowed('0.35.0', '0.59.0', 'minor', 'golang.org/x/crypto'))
        self.assertEqual(r.version('2.0.16+zstd.1.5.7'), (2, 0, 16))

    def test_recipes(self):
        self.assertEqual(len(r.recipe('garage-webui')[1]), 2)
        self.assertGreaterEqual(len(r.opted()), 11)

    def test_nuget_never_downgrades_or_creates_references(self):
        with tempfile.TemporaryDirectory() as temp:
            with chdir(temp):
                Path('src').mkdir()
                project = Path('src/main.csproj')
                project.write_text('<Project><PackageReference Include="A" Version="3.1.12"/></Project>')
                adapters.nuget_bump([dict(name='A', version='3.2.0')])
                adapters.nuget_bump([dict(name='A', version='3.1.0')])
                self.assertIn('3.2.0', project.read_text())
                with self.assertRaises(ValueError):
                    adapters.nuget_bump([dict(name='B', version='3.2.0')])

    def test_alternatives_and_manual_majors(self):
        vuln = {'id': 'GHSA-a', 'affected': [{'package': {'name': 'a', 'ecosystem': 'npm'}, 'ranges': [
            {'type': 'SEMVER', 'events': [{'fixed': v} for v in ['2.0.0', '1.4.0', '1.2.4']]}]}]}
        items, blocked = r.select_updates({('npm', 'a', '1.2.3'): {'GHSA-a': vuln}}, 'minor', 'js')
        self.assertEqual(items[0]['candidates'], ['1.2.4', '1.4.0'])
        self.assertEqual(items[0]['review'], ['2.0.0'])
        self.assertFalse(blocked)

    def test_existing_pins_survive_and_stale_selectors_are_dropped(self):
        pins = ['@scope/a@1.0.0@1.0.2', '@scope/a@2.0.0@2.1.0']
        self.assertEqual(r.applicable(pins, {('npm', '@scope/a', '1.0.0'): {}}, 'js'), pins[:1])
        self.assertEqual(r.merge_pins(pins, [], 'js'), pins)
        self.assertEqual(r.merge_pins(['rand@0.8.8'], [dict(name='rand', new='0.9.5')], 'rust'),
                         ['rand@0.8.8', 'rand@0.9.5'])

    def test_multi_ecosystem_writer_only_changes_the_selected_block(self):
        text = Path('apps/garage-webui/melange.yaml').read_text()
        changed = r.set_deps(text, ['a@1.1.0@1.1.2'], 0)
        (_, js), (_, go) = r.recipe('garage-webui')[1]
        self.assertEqual(r.set_deps(changed, go['with']['deps'].splitlines(), 1), changed)
        self.assertEqual(r.set_deps(changed, js['with']['deps'].splitlines(), 0), text)
        self.assertIn('a@1.1.0@1.1.2', r.set_deps(changed, [], 1))

    def test_cargo_can_resolve_parallel_lines(self):
        with tempfile.TemporaryDirectory() as temp, chdir(temp), patch.object(r, 'run') as command:
            Path('Cargo.lock').write_text(''.join(f'[[package]]\nname="rand"\nversion="{v}"\n'
                                                  for v in ['0.8.5', '0.9.2']))
            r.apply_pins('rust', ['rand@0.8.8', 'rand@0.9.5'], temp)
            self.assertEqual([x.args[3:] for x in command.call_args_list],
                             [('rand@0.8.5', '--precise', '0.8.8'), ('rand@0.9.2', '--precise', '0.9.5')])

    def test_py_inventory_never_executes_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'bs4').mkdir()
            (root / 'bs4/__init__.py').write_text('raise RuntimeError()\n__version__="1.2.3"')
            (root / 'unknown').mkdir()
            inventory, missing = adapters.vendored_python(root, root)
            self.assertEqual(inventory.read_text(), 'beautifulsoup4==1.2.3\n')
            self.assertEqual(missing, ['unknown'])

    def test_go_calls_are_distinct_from_module_findings(self):
        data = '{"config":{}}\n{"finding":{"osv":"GO-1","trace":[{"module":"a"}]}}\n' \
               '{"finding":{"osv":"GO-2","trace":[{"function":"f"}]}}'
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(adapters.go_reachability(lambda *args: data, Path(tmp)/'out'), ['GO-2'])

    def test_parent_must_actually_remove_the_vulnerable_child(self):
        change = dict(name='p', old='1.0.0', new='1.1.0', ecosystem='npm', child=['a', '1.2.3'])
        initial = {('npm', 'p', '1.0.0'): {}, ('npm', 'a', '1.2.3'): {'x': {}}}
        final = {('npm', 'p', '1.1.0'): {}, ('npm', 'a', '1.2.3'): {'x': {}}}
        with self.assertRaises(r.PolicyError):
            r.validate_graph(initial, final, [change], 'minor')

    def test_discovery_includes_node_dependants(self):
        from scripts.packages import discover
        impacted = discover(Path('.'), changes=['apps/nodejs-22/melange.yaml'])
        self.assertIn('nodejs-22', impacted['base_packages'])
        self.assertIn('seerr', impacted['deps_tier_1'])
        self.assertIn('garage-webui', impacted['apko_images'])
        self.assertNotIn('configarr', impacted['apko_images'])

    def test_pnpm_workspace_preserves_settings_and_matches_scoped_selectors(self):
        import yaml
        with tempfile.TemporaryDirectory() as temp, chdir(temp):
            workspace = Path('pnpm-workspace.yaml')
            workspace.write_text("packages: ['a']\noverrides: {x: 1.0.0}\n")
            pins = r.parse_pins('@scope/a@1.2.3@1.2.4')
            adapters.pnpm_workspace(pins)
            self.assertEqual(yaml.safe_load(workspace.read_text()), {
                'packages': ['a'], 'overrides': {'x': '1.0.0', '@scope/a@1.2.3': '1.2.4'}})
            lock = Path('pnpm-lock.yaml')
            lock.write_text("packages: {'@scope/a@1.2.3': {}, '@scope/a@1.2.4': {}}")
            with self.assertRaises(ValueError):
                adapters.check_js_lock('js', pins)
            lock.write_text("packages: {'@scope/a@1.2.4': {}}")
            adapters.check_js_lock('js', pins)

    def test_python_rejects_pins_and_bad_names_are_rejected(self):
        with self.assertRaises(ValueError):
            r.apply_pins('python', ['module@1.1.1'], '.')
        with self.assertRaises(ValueError):
            r.parse_pins('module$(x)@1.0.0')
