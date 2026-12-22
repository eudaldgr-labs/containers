from datetime import date
import unittest

from scripts.remediation import audit, compare


class EvidenceTests(unittest.TestCase):
    def test_gate_tracks_version_and_severity(self):
        old = 'npm', 'a', '1.0.0', 'GHSA-a'
        new = 'npm', 'a', '1.0.1', 'GHSA-a'
        self.assertEqual(compare.compare({old: 'HIGH'}, {old: 'HIGH'})['violations'], [])
        self.assertEqual(compare.compare({old: 'HIGH'}, {new: 'HIGH'})['violations'], [new])
        self.assertEqual(compare.compare({old: 'MEDIUM'}, {old: 'HIGH'})['violations'], [old])
        self.assertEqual(compare.compare({old: 'HIGH'}, {old: 'CRITICAL'})['violations'], [old])
        self.assertEqual(compare.compare({old: 'HIGH'}, {})['removed'], [old])

    def test_trivy_ignores_secret_matches_but_not_advisories(self):
        report = {'runs': [{'results': [
            {'ruleId': 'some-secret', 'message': {'text': 'Secret example'}},
            {'ruleId': 'CVE-1', 'message': {'text': 'Package: nodejs-22\nInstalled Version: 1.0.0\n'
                                                     'Vulnerability CVE-1\nSeverity: HIGH\n'}},
        ]}]}
        self.assertEqual(compare.trivy(report), {('trivy', 'nodejs-22', '1.0.0', 'CVE-1'): 'HIGH'})
        report['runs'][0]['results'][1]['message']['text'] = 'truncated'
        with self.assertRaises(KeyError):
            compare.trivy(report)

    def test_no_evidence_is_not_a_clean_scan(self):
        with self.assertRaises(ValueError):
            compare.grype({})
        with self.assertRaises(ValueError):
            compare.trivy({'runs': []})

    def test_missing_image_preserves_last_complete_observation(self):
        before = {'app': [dict(date='2026-10-01', findings=['CVE-old']),
                          dict(date='2026-12-01', findings=['CVE-current'])]}
        today = date(2026, 12, 3)
        after = audit.history(before, {}, today)
        self.assertEqual(after['app'], [before['app'][1]])
        after = audit.history(after, {'app': set()}, today)
        self.assertEqual(after['app'][-1]['findings'], [])
        self.assertEqual(audit.history(after, {'app': set()}, today), after)

    def test_runtime_provider_status(self):
        self.assertEqual(audit.runtime_status('nodejs-22', ['2'], {'nodejs-22': {'1'}}), 'Check runtime provider')
        self.assertEqual(audit.runtime_status('nodejs-22', ['2'], {'nodejs-22': {'2'}}), 'Wolfi update available')
        self.assertEqual(audit.runtime_status('nodejs-22', [], {}), 'No published fix')

    def test_vex_must_match_image_component_and_expiry(self):
        statement = {'vulnerability': {'name': 'CVE-1'}, 'products': [{
            '@id': 'repo@sha256:a', 'subcomponents': [{'@id': 'pkg:npm/a@1.2.3'}]}],
            'status': 'not_affected', 'impact_statement': 'No call path',
            'justification': 'vulnerable_code_not_in_execute_path', 'expires': '2026-12-01'}
        def note(ref='repo@sha256:a', pkg='pkg:npm/a@1.2.3', today=date(2026, 12, 1)):
            return audit.vex_note([statement], ref, pkg, 'CVE-1', today)
        self.assertIn('No call path', note())
        self.assertIsNone(note(today=date(2026, 12, 2)))
        self.assertIsNone(note(ref='repo@sha256:b'))
        self.assertIsNone(note(pkg='pkg:npm/a@1.2.4'))
        del statement['justification']
        self.assertIsNone(note())

    def test_gate_rejects_residual_findings_for_committed_selectors(self):
        steps = [(1, {'with': {'language': 'js', 'deps': 'a@1.0.0@1.1.0'}})]
        findings = {('npm', 'a', '1.0.0', 'GHSA-a'): 'LOW'}
        self.assertEqual(compare.missed_floors(steps, findings), ['a@1.0.0@1.1.0'])
        self.assertEqual(compare.missed_floors(steps, [('npm', 'a', '2.0.0', 'GHSA-a')]), [])
        self.assertEqual(compare.missed_floors(steps, [('go-module', 'a', '1.0.0', 'GO-1')]), [])
