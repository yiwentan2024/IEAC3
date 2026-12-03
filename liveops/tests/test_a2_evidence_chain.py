"""Offline end-to-end chain: live-operation facts -> A2-case-2 -> verifier.

The fact dictionary mirrors what liveops.collector.fetch_live exports for one
completed release cycle (source release, post-release finding, bound
requirement, fix PR, target gates, archived verbose unit run, release decision
and target tag). The assembled case is judged by the unmodified verifier and
compared against the frozen oracle rows; deliberate single-field mutations must
surface as the expected obligation outcomes or fail the collection closed.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from liveops.collector import CollectorError, assemble
from liveops.replay_check import check
from verifier.closure_audit import sha, verify

POLICY = ('release_policy_version: P-1\n'
          'service_id: inventory-service\n'
          'waivable_gates: [scan]\n'
          'waiver_approvers: [qa-lead]\n'
          'exclusion_authorities: [qa-lead]\n'
          'approved_sources: [stage-deploy-http]\n')

T0 = '2026-01-01T00:00:00Z'
CUTOFF = '2026-01-01T01:00:00Z'
OBSERVED = '2026-01-01T01:05:00Z'
REQ_AT = '2026-01-01T01:05:02Z'
MERGED = '2026-01-01T01:08:00Z'
BUILT = '2026-01-01T01:09:00Z'
STARTED = '2026-01-01T01:10:00Z'
FINISHED = '2026-01-01T01:10:05Z'
APPROVED = '2026-01-01T01:11:00Z'
TARGET_TAG = '2026-01-01T01:12:00Z'
VERIFIED = '2026-01-01T01:13:00Z'
DUE = '2026-01-01T01:30:00Z'
AUDIT = '2026-01-01T02:00:00Z'

CUTOFF_COMMIT = 'a' * 40
MERGE_COMMIT = 'b' * 40
TARGET_COMMIT = 'c' * 40
ARTIFACT = 'sha256:' + 'd' * 64
RULE_SHA = 'sha256:' + 'e' * 64
UNIT_CMD = 'python3 -m unittest discover -s tests -v'
UNIT_NAMES = ['test_health_degrades_when_broken',
              'test_health_ok_when_not_broken', 'test_version_exposed']


def _coverage(ok=True):
    class_name = 'tests.test_service.TestService'
    lines = [f'{n} ({class_name}.{n}) ... ok' for n in UNIT_NAMES]
    status = 'OK' if ok else 'FAILED (failures=1)'
    output = '\n'.join(lines + ['', 'Ran 3 tests in 0.003s', '', status]) + '\n'
    return {'command': UNIT_CMD, 'exit_code': 0 if ok else 1, 'tests_run': 3,
            'test_ids': [f'{class_name}.{n}' for n in UNIT_NAMES],
            'failures': 0 if ok else 1, 'errors': 0, 'skips': 0,
            'stdout_path': 'evidence/N03/target/unit-verbose.txt',
            'stdout_sha256': sha(output),
            'started_at': STARTED, 'finished_at': FINISHED}


def _facts(ok=True, release_line='release: release/N03\n', wrong_from=False):
    inventory, dispositions, issues, close_actors = [], [], [], {}
    for i, stage in enumerate(['dev', 'qa', 'prod'], 1):
        sig = f'SIG-{i:03d}'
        payload = {'stage': stage, 'http_status': 200, 'latency_ms': 40}
        inventory.append({'signal_id': sig, 'source': 'stage-deploy-http',
                          'event_time': T0, 'ingest_time': T0, 'payload': payload,
                          'payload_sha256': sha(payload)})
        issues.append({'number': i, 'state': 'closed', 'created_at': T0,
                       'body': f'kind: signal\nsignal_id: {sig}\ncycle: N03\n'
                               f'source: stage-deploy-http\nevent_time: {T0}',
                       'labels': [{'name': 'signal'}], 'user': {'login': 'automation'}})
        close_actors[str(i)] = ('qa-lead', CUTOFF)
        dispositions.append({'disposition_id': f'DISP-{i:03d}', 'signal_id': sig,
                             'decision': 'RESOLVED', 'decision_time': T0,
                             'actor': 'qa-lead', 'effective': True, 'reason': 'handled'})
    issues.append({'number': 7, 'state': 'open', 'created_at': OBSERVED,
                   'body': f'kind: finding\n{release_line}\nUsers report stale /version data.\n',
                   'labels': [{'name': 'finding'}], 'user': {'login': 'qa-lead'}})
    from_ref = '#8' if wrong_from else '#7'
    issues.append({'number': 12, 'state': 'open', 'created_at': REQ_AT,
                   'body': f'kind: requirement\nfrom-finding: {from_ref}\ndue: {DUE}\n\n'
                           f'Fix the reported defect.',
                   'labels': [{'name': 'requirement'}], 'user': {'login': 'qa-lead'}})
    cov = _coverage(ok)
    manifest = {'artifact': 'dist/app.pyz', 'sha256': ARTIFACT,
                'source_commit': MERGE_COMMIT, 'built_at': BUILT}
    frozen = {'release_id': 'release/N03', 'artifact_sha256': ARTIFACT,
              'policy_version': 'P-1', 'generated_at': CUTOFF,
              'service': 'inventory-service'}
    target_snap = {'release_id': 'release/N03-target', 'artifact_sha256': ARTIFACT,
                   'policy_version': 'P-1', 'generated_at': TARGET_TAG,
                   'service': 'inventory-service'}
    return {
        'collector_version': 'liveops-collector-3', 'case_schema': 'A2-case-2',
        'audit_time': AUDIT, 'scenario_id': 'N03',
        'inventory': inventory, 'dispositions': dispositions,
        'gates': [{'gate_id': 'unit', 'required': True, 'status': 'PASS',
                   'evaluated_at': T0},
                  {'gate_id': 'scan', 'required': True, 'status': 'PASS',
                   'evaluated_at': T0}],
        'target_gates': [
            {'gate_id': 'scan', 'required': True, 'status': 'PASS',
             'evaluated_at': BUILT, 'exit_code': 0},
            {'gate_id': 'unit', 'required': True,
             'status': 'PASS' if ok else 'FAIL',
             'evaluated_at': FINISHED, 'exit_code': 0 if ok else 1}],
        'target_verification': [
            {'release_id': 'release/N03-target', 'verified_at': VERIFIED,
             'test_passed': ok, 'manifest_complete': True,
             'coverage_complete': ok, 'selected_path_valid': True, 'closed': ok,
             'service_id': 'inventory-service', 'test_count': cov['tests_run'],
             'target_commit': TARGET_COMMIT, 'unit_exit_code': cov['exit_code'],
             'coverage': cov, 'manifest_sha256': sha(manifest)}],
        'build_manifest': manifest,
        'release_decision': {
            'decision_id': 'DEC-N03-TARGET', 'episode_id': 'release/N03-target',
            'change_ids': ['PR-#13'], 'artifact_id': f'ART-{MERGE_COMMIT[:12]}',
            'approved_at': APPROVED, 'approved_by': 'qa-lead'},
        'target_anchor': {'source_is_ancestor': True, 'app_unchanged': True},
        'tag_time': CUTOFF, 'target_tag_time': TARGET_TAG,
        'cutoff_commit': CUTOFF_COMMIT, 'target_commit': TARGET_COMMIT,
        'snapshot_frozen': frozen, 'snapshot_current': dict(frozen),
        'target_snapshot_frozen': target_snap,
        'policy_text': POLICY, 'collection_rule_sha': RULE_SHA,
        'finding_observation_complete': True,
        'inventory_source_sha256': sha(inventory), 'inventory_source_ref': 'abc123',
        'cutoff_tag': 'release/N03', 'target_tag': 'release/N03-target',
        'asset_sha': ARTIFACT,
        'issues': issues,
        'pulls': [{'number': 13, 'state': 'closed', 'merged_at': MERGED,
                   'merge_commit_sha': MERGE_COMMIT,
                   'body': 'kind: fix-pr\nfinding: #7\nrequirement: #12\n',
                   'user': {'login': 'dev1'}}],
        'reviews_by_pr': {}, 'pr_comments_by_pr': {}, 'close_actors': close_actors,
    }


class EvidenceChainTest(unittest.TestCase):

    def test_clean_cycle_closes_with_recomputed_booleans(self):
        case = assemble(_facts())
        self.assertEqual(case['schema_version'], 'A2-case-2')
        self.assertEqual(len(case['episodes']), 2,
                         'source and target episodes must both be registered')
        result = verify(case)
        self.assertEqual(result['machine_decision'], 'CLOSED')
        self.assertEqual(result['evidence_status'], 'COMPLETED')
        self.assertEqual(result['obligations'][0]['status'], 'CLOSED')
        self.assertTrue(result['input_binding']['match'])
        row = check('N03', case)
        self.assertTrue(row['match'], row)

    def test_misbound_requirement_is_a_binding_fault(self):
        row = check('A202', assemble(_facts(wrong_from=True)))
        self.assertEqual(row['observed_decision'], 'OPEN')
        self.assertIn('A2_FINDING_REQUIREMENT_INVALID', row['observed_codes'])
        self.assertTrue(row['match'], row)

    def test_unfilled_attribution_stays_insufficient(self):
        row = check('U02', assemble(_facts(release_line='')))
        self.assertEqual(row['observed_decision'], 'OPEN')
        self.assertEqual(row['evidence_status'], 'NFI')
        self.assertIn('A2_UNRESOLVED_SOURCE_ATTRIBUTION', row['observed_codes'])
        self.assertTrue(row['match'], row)

    def test_failed_target_gates_block_the_obligation(self):
        row = check('A203', assemble(_facts(ok=False)))
        self.assertEqual(row['observed_decision'], 'OPEN')
        self.assertIn('A2_TARGET_VALIDATION_FAILED', row['observed_codes'])
        self.assertTrue(row['match'], row)

    def test_missing_coverage_fails_the_collection_closed(self):
        facts = _facts()
        del facts['target_verification'][0]['coverage']
        with self.assertRaises(CollectorError):
            assemble(facts)

    def test_missing_declared_booleans_fail_the_collection_closed(self):
        facts = _facts()
        del facts['target_verification'][0]['test_passed']
        with self.assertRaises(CollectorError):
            assemble(facts)

    def test_missing_manifest_fails_the_collection_closed(self):
        facts = _facts()
        facts['build_manifest'] = None
        with self.assertRaises(CollectorError):
            assemble(facts)

    def test_unanchored_target_fails_the_collection_closed(self):
        facts = _facts()
        facts['target_anchor'] = {'source_is_ancestor': True, 'app_unchanged': False}
        with self.assertRaises(CollectorError):
            assemble(facts)

    def test_declared_boolean_mismatch_is_flagged(self):
        facts = _facts()
        facts['target_verification'][0]['test_passed'] = False
        result = verify(assemble(facts))
        self.assertEqual(result['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_DECLARATION_MISMATCH', result['failure_codes'])


if __name__ == '__main__':
    unittest.main()
