"""T01-T16 semantic-group suite over the repaired A2 contract.

Each class pins one group of the required-coverage matrix (taskbook section 7,
test ids T01-T16). The groups map to contract rules R01-R12 through the
test_ids column of the frozen A2_contract_rules.csv. Every case is a synthetic
A2-case-2 variant built in-process; no network or GitHub execution.

T02's old-implementation records (the four wrong CLOSED verdicts) are produced
by the A0 reproduction against the read-only old tree and archived with the
delivery results; this module pins the repaired side of the same four defects.
"""
import copy
import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scenarios.a2_cases import (add_obligation, base_case_a2, build_a2, reseal,
                                coverage_block)
from verifier.closure_audit import sha, verify

TEST_IDS = ['tests.test_service.HealthTests.test_health_ok',
            'tests.test_service.HealthTests.test_ready',
            'tests.test_service.VersionTests.test_version']


def two_obligations(second_due='2026-10-20T12:00:00Z'):
    """Source episode plus two complete finding chains on chained targets."""
    case = base_case_a2()
    add_obligation(case, 'F-01')
    add_obligation(case, 'F-02', target_id='LAB-R3', commit='commit-target-3',
                   parent=['LAB-R2'], due_at=second_due)
    return reseal(case)


def _codes(result):
    return set(result['failure_codes'])


class T01LegalNormalPaths(unittest.TestCase):
    """R01/R10: provable no-trigger, legal successors and completed obligations."""

    def test_no_trigger_closes_with_not_applicable(self):
        r = verify(build_a2('N01'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'NOT_APPLICABLE')
        self.assertEqual(r['obligations'], [])

    def test_single_completed_obligation(self):
        r = verify(build_a2('N03'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'COMPLETED')
        self.assertEqual([o['status'] for o in r['obligations']], ['CLOSED'])

    def test_multiple_completed_obligations(self):
        r = verify(two_obligations())
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'COMPLETED')
        self.assertEqual([o['finding_id'] for o in r['obligations']], ['F-01', 'F-02'])
        self.assertTrue(all(o['status'] == 'CLOSED' for o in r['obligations']))


class T02FourDefects(unittest.TestCase):
    """R04/R05/R07/R08: the four wrong CLOSED paths stay OPEN and hit the clause."""

    def test_c01_arbitrary_requirement_id(self):
        r = verify(build_a2('C01'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_REQUIREMENT_NOT_FOUND', _codes(r))

    def test_c02_target_equals_source(self):
        r = verify(build_a2('C02'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_SAME_AS_SOURCE', _codes(r))

    def test_c03_verification_before_finding(self):
        r = verify(build_a2('C03'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_VERIFICATION_PRECEDES_FINDING', _codes(r))

    def test_c04_unrelated_source_without_evidence(self):
        r = verify(build_a2('C04'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_ATTRIBUTION_UNVERIFIED', _codes(r))


class T03RequirementPrecision(unittest.TestCase):
    """R05: exact entity, revision, creator and acceptance state."""

    def test_arbitrary_id_is_not_found(self):
        r = verify(build_a2('C01'))
        self.assertIn('A2_REQUIREMENT_NOT_FOUND', _codes(r))

    def test_wrong_creator_is_invalid(self):
        c = build_a2('N03')
        c['requirements'][0]['created_by_finding_id'] = 'F-WRONG'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_FINDING_REQUIREMENT_INVALID', _codes(r))

    def test_revision_mismatch(self):
        r = verify(build_a2('C13'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_REQUIREMENT_REVISION_MISMATCH', _codes(r))

    def test_link_stale_revision(self):
        c = build_a2('N03')
        c['findings'][0]['requirement_link']['requirement_revision'] = 1
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_REQUIREMENT_REVISION_MISMATCH', _codes(r))

    def test_unaccepted_requirement(self):
        c = build_a2('N03')
        c['requirements'][0]['status'] = 'PROPOSED'
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_REQUIREMENT_NOT_ACCEPTED', _codes(r))


class T04TargetIdentity(unittest.TestCase):
    """R07: target differs from source, same service, legal successor, present."""

    def test_target_equals_source(self):
        self.assertIn('A2_TARGET_SAME_AS_SOURCE', _codes(verify(build_a2('C02'))))

    def test_wrong_service(self):
        c = build_a2('N03')
        c['episodes'][1]['service_id'] = 'other-service'
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_IDENTITY_UNKNOWN', _codes(r))

    def test_missing_target_episode(self):
        c = build_a2('N03')
        c['findings'][0]['target']['episode_id'] = 'LAB-NOPE'
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_EPISODE_NOT_FOUND', _codes(r))

    def test_unsupported_relation(self):
        self.assertIn('A2_TARGET_RELATION_UNSUPPORTED', _codes(verify(build_a2('C06'))))

    def test_released_before_source_cutoff(self):
        c = build_a2('N03')
        c['episodes'][1]['released_at'] = '2026-10-19T09:00:00Z'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_NOT_LEGAL_SUCCESSOR', _codes(r))


class T05TargetIntegrity(unittest.TestCase):
    """R11: every pinned target item is required; booleans cannot substitute."""

    def test_missing_gates(self):
        r = verify(build_a2('C14'))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_GATES_MISSING', _codes(r))

    def test_manifest_digest_disagreement(self):
        r = verify(build_a2('C15'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_MANIFEST_INVALID', _codes(r))

    def test_skipped_tests_break_coverage(self):
        self.assertIn('A2_TARGET_COVERAGE_INVALID', _codes(verify(build_a2('C08'))))

    def test_stdout_digest_must_be_valid(self):
        self.assertIn('A2_TARGET_UNIT_RUN_INVALID', _codes(verify(build_a2('C09'))))

    def test_missing_coverage_is_nfi(self):
        c = build_a2('N03')
        c['episodes'][1]['coverage'] = {}
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_EVIDENCE_INSUFFICIENT', _codes(r))

    def test_test_id_list_must_match_tests_run(self):
        c = build_a2('N03')
        cov = coverage_block(test_ids=TEST_IDS[:2])
        c['episodes'][1]['coverage'] = cov
        c['test_runs'][0].update({'exit_code': 0, 'tests_run': 3,
                                  'stdout_sha256': cov['stdout_sha256']})
        c['findings'][0]['target']['declared'].update({'coverage_complete': False,
                                                       'closed': False})
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_UNIT_RUN_INVALID', _codes(r))

    def test_declared_false_against_green_evidence_is_mismatch(self):
        c = build_a2('N03')
        c['findings'][0]['target']['declared'] = {
            k: False for k in ('manifest_complete', 'coverage_complete',
                               'selected_path_valid', 'closed', 'test_passed')}
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_DECLARATION_MISMATCH', _codes(r))


class T06SelectedPath(unittest.TestCase):
    """R06: the exact typed path, not a set of individually valid objects."""

    def test_decision_must_approve_the_target_episode(self):
        c = build_a2('N03')
        c['release_decisions'][0]['episode_id'] = 'LAB-R1'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SELECTED_PATH_MISMATCH', _codes(r))

    def test_build_must_contain_the_selected_change(self):
        c = build_a2('N03')
        c['builds'][0]['change_ids'] = ['CHG-OTHER']
        r = verify(c)
        self.assertIn('A2_SELECTED_PATH_MISMATCH', _codes(r))

    def test_every_typed_edge_must_be_named(self):
        c = build_a2('N03')
        c['selected_paths'][0]['edges'] = ['implements', 'triggers']
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_SELECTED_PATH_MISSING', _codes(r))

    def test_bare_valid_boolean_without_objects_is_rejected(self):
        c = build_a2('N03')
        c['selected_paths'] = []
        del c['findings'][0]['target']['path_id']
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_SELECTED_PATH_MISSING', _codes(r))

    def test_test_run_must_bind_the_selected_build(self):
        c = build_a2('N03')
        c['test_runs'][0]['build_id'] = 'BUILD-OTHER'
        r = verify(c)
        self.assertIn('A2_SELECTED_PATH_MISMATCH', _codes(r))


class T07TimeBoundaries(unittest.TestCase):
    """R08: frozen inequalities, boundary equality allowed where fixed."""

    def test_verification_precedes_finding(self):
        self.assertIn('A2_TARGET_VERIFICATION_PRECEDES_FINDING', _codes(verify(build_a2('C03'))))

    def test_verification_after_audit_is_not_yet_visible(self):
        c = build_a2('N03')
        c['findings'][0]['target']['verified_at'] = '2026-10-22T00:00:00Z'
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_VERIFICATION_NOT_YET_VISIBLE', _codes(r))

    def test_creation_equals_acceptance_is_legal(self):
        c = build_a2('N03')
        c['requirements'][0]['accepted_at'] = c['requirements'][0]['created_at']
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'CLOSED')

    def test_merge_before_acceptance_breaks_order(self):
        c = build_a2('N03')
        c['changes'][0]['merged_at'] = '2026-10-19T13:30:00Z'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_SELECTED_PATH_TEMPORAL_ORDER', _codes(r))

    def test_target_gate_after_target_cutoff(self):
        c = build_a2('N03')
        c['episodes'][1]['gates'][0]['evaluated_at'] = '2026-10-20T09:30:00Z'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('GATE_POST_CUTOFF', _codes(r))


class T08UnknownStates(unittest.TestCase):
    """R07/R08: PENDING, NFI, due-and-failed and unknown attribution stay distinct."""

    def test_not_yet_due_is_pending(self):
        c = build_a2('N03')
        c['findings'][0]['target']['due_at'] = '2027-01-01T00:00:00Z'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'PENDING')
        self.assertEqual(r['obligations'][0]['status'], 'PENDING')

    def test_due_without_decisive_evidence_is_nfi(self):
        c = build_a2('N03')
        c['episodes'][1]['coverage'] = {}
        r = verify(c)
        self.assertEqual(r['evidence_status'], 'NFI')

    def test_due_with_failed_verification(self):
        r = verify(build_a2('A203'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_TARGET_COVERAGE_INVALID', _codes(r))

    def test_unknown_attribution_is_nfi(self):
        r = verify(build_a2('U02'))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_UNRESOLVED_SOURCE_ATTRIBUTION', _codes(r))


class T09ScopeAndEmptySets(unittest.TestCase):
    """R03/R04: unknown is not empty; evidence-backed unrelated is allowed."""

    def test_empty_findings_requires_complete_observation(self):
        c = build_a2('N01')
        c['scope']['finding_observation_complete'] = False
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_FINDING_SCOPE_NOT_ATTESTED', _codes(r))

    def test_unattested_collector(self):
        self.assertIn('A1_SCOPE_NOT_ATTESTED', _codes(verify(build_a2('U01'))))

    def test_evidence_backed_unrelated_exclusion(self):
        r = verify(build_a2('C16'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(len(r['attribution_exclusions']), 1)

    def test_self_declared_exclusion_is_rejected(self):
        r = verify(build_a2('C17'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_UNRELATED_ATTRIBUTION_INVALID', _codes(r))


class T10MultipleObligations(unittest.TestCase):
    """R10: aggregation keeps every obligation and its state."""

    def test_completed_plus_pending(self):
        r = verify(two_obligations(second_due='2027-01-01T00:00:00Z'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'PENDING')
        statuses = {o['finding_id']: o['status'] for o in r['obligations']}
        self.assertEqual(statuses, {'F-01': 'CLOSED', 'F-02': 'PENDING'})

    def test_duplicate_finding_identity_is_not_dropped(self):
        c = two_obligations()
        c['findings'][1]['finding_id'] = 'F-01'
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(len(r['obligations']), 2)
        self.assertEqual([o['finding_id'] for o in r['obligations']], ['F-01', 'F-01'])

    def test_declared_aggregate_drift(self):
        self.assertIn('A2_OBLIGATION_AGGREGATION_INVALID', _codes(verify(build_a2('C12'))))


class T11HistoricalComparison(unittest.TestCase):
    """R01/R09/R11: stored history is recomputed; both mismatch directions block."""

    def test_stored_false_recompute_true_mismatch(self):
        r = verify(build_a2('C11'))
        self.assertFalse(r['audit_closed_as_of'])
        self.assertFalse(r['historical_recompute']['match'])
        self.assertIn('A2_HISTORICAL_RECOMPUTE_MISMATCH', _codes(r))

    def test_stored_true_recompute_false_mismatch(self):
        c = build_a2('B01')
        _complete_chain(c)
        c['stored_historical'] = {'closed': True, 'cutoff': '2026-10-19T10:00:00Z'}
        r = verify(c)
        self.assertFalse(r['audit_closed_as_of'])
        self.assertFalse(r['historical_recompute']['recomputed_closed'])
        self.assertIn('A2_HISTORICAL_RECOMPUTE_MISMATCH', _codes(r))

    def test_consistent_open_history_is_retained(self):
        c = build_a2('B01')
        _complete_chain(c)
        c['stored_historical'] = {'closed': False, 'cutoff': '2026-10-19T10:00:00Z'}
        r = verify(c)
        self.assertTrue(r['historical_recompute']['match'])
        self.assertFalse(r['historical_closed_as_of'])
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['obligations'][0]['status'], 'CLOSED')


def _complete_chain(case):
    """Attach one fully-green target chain to an already-sealed source case."""
    add_obligation(case, 'F-01')
    return reseal(case)


class T12InputBinding(unittest.TestCase):
    """R02: pinned-input digests detect drift, including under unchanged labels."""

    def test_post_seal_gate_change_is_detected(self):
        r = verify(build_a2('C10'))
        self.assertIn('A2_INPUT_BINDING_INVALID', _codes(r))
        self.assertIn('GATE_REQUIRED_FAILED', _codes(r))

    def test_content_drift_under_same_version_label(self):
        c = build_a2('N03')
        c['policy']['waiver_approvers'] = list(c['policy']['waiver_approvers']) + ['intruder']
        r = verify(c)
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_INPUT_BINDING_INVALID', _codes(r))


class T13HistoricalChain(unittest.TestCase):
    """R09: later episodes never rewrite an earlier verdict."""

    def test_intermediate_episode_on_the_line(self):
        r = verify(build_a2('C05'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertTrue(r['historical_closed_as_of'])

    def test_later_success_cannot_mask_historical_error(self):
        c = build_a2('B01')
        _complete_chain(c)
        r = verify(c)
        self.assertFalse(r['audit_closed_as_of'])
        self.assertFalse(r['historical_closed_as_of'])
        self.assertIn('GATE_REQUIRED_FAILED', _codes(r))


class T14OutputAndCli(unittest.TestCase):
    """R12: exit codes and output payloads are pinned, not just exit 0."""

    def _cli(self, payload, allow_open=False):
        tmp = Path(tempfile.mkdtemp(prefix='a2-cli-'))
        src, dst = tmp / 'case.json', tmp / 'result.json'
        src.write_text(payload if isinstance(payload, str) else json.dumps(payload),
                       encoding='utf-8')
        cmd = [sys.executable, '-B', '-m', 'verifier.closure_audit',
               '--input', str(src), '--output', str(dst)]
        if allow_open:
            cmd.append('--allow-open')
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        return p.returncode, (json.loads(dst.read_text(encoding='utf-8')) if dst.is_file() else None)

    def test_closed_exits_zero(self):
        rc, out = self._cli(build_a2('N01'))
        self.assertEqual(rc, 0)
        self.assertEqual(out['machine_decision'], 'CLOSED')

    def test_strict_open_exits_two_and_allow_open_exits_zero(self):
        rc, out = self._cli(build_a2('A101'))
        self.assertEqual(rc, 2)
        self.assertEqual(out['machine_decision'], 'OPEN')
        rc, out = self._cli(build_a2('A101'), allow_open=True)
        self.assertEqual(rc, 0)
        self.assertEqual(out['machine_decision'], 'OPEN')

    def test_unsupported_schema_exits_three(self):
        rc, out = self._cli({'schema_version': 'X-future-9'})
        self.assertEqual(rc, 3)
        self.assertIn('A2_UNSUPPORTED_SCHEMA', out['failure_codes'])

    def test_invalid_input_exits_three(self):
        rc, out = self._cli('{not json')
        self.assertEqual(rc, 3)
        self.assertIn('INPUT_INVALID', out['failure_codes'])


def _shift_times(value):
    """Rewrite every UTC timestamp to the +08:00 representation of the same instant."""
    if isinstance(value, str) and len(value) == 20 and value.endswith('Z') \
            and value[4] == '-' and value[10] == 'T':
        stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
        return stamp.astimezone(dt.timezone(dt.timedelta(hours=8))).isoformat()
    if isinstance(value, dict):
        return {k: _shift_times(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shift_times(v) for v in value]
    return value


def _redigest(case):
    """Recompute the payload self-digests that cover rewritten timestamps."""
    case['scope']['collector_attestation']['inventory_sha256'] = sha(case['raw_signals'])
    snap = case['snapshot']
    snap['current_payload'] = copy.deepcopy(snap['frozen_payload'])
    snap['frozen_sha256'] = sha(snap['frozen_payload'])
    for ep in case.get('episodes') or []:
        ep['snapshot']['sha256'] = sha(ep['snapshot']['payload'])
    return case


class T15Determinism(unittest.TestCase):
    """R12: same frozen input, same result; timezone-equivalent inputs agree."""

    def test_repeated_verification_is_stable(self):
        case = build_a2('N03')
        before = json.dumps(case, sort_keys=True)
        r1 = verify(case)
        r2 = verify(case)
        self.assertEqual(r1, r2)
        self.assertEqual(json.dumps(case, sort_keys=True), before)

    def test_timezone_equivalent_input_is_equivalent(self):
        base = verify(build_a2('N03'))
        shifted = reseal(_redigest(_shift_times(build_a2('N03'))))
        r = verify(shifted)
        self.assertEqual(r['machine_decision'], base['machine_decision'])
        self.assertEqual(r['evidence_status'], base['evidence_status'])
        self.assertEqual(r['failure_codes'], base['failure_codes'])
        self.assertEqual([o['status'] for o in r['obligations']],
                         [o['status'] for o in base['obligations']])


class T16InheritedSourceProtection(unittest.TestCase):
    """R03/R08: A1 guards still fire under the A2-case-2 schema."""

    A1_EXPECTATIONS = {
        'A101': 'A1_EFFECTIVE_DISPOSITION_COUNT',
        'A102': 'A1_EFFECTIVE_DISPOSITION_COUNT',
        'A103': 'A1_UNRESOLVED_SIGNAL',
        'A104': 'A1_UNAUTHORIZED_EXCLUSION',
        'A105': 'A1_SIGNAL_DIGEST_INVALID',
        'A201': 'A1_LATE_SIGNAL',
        'U01': 'A1_SCOPE_NOT_ATTESTED',
        'B01': 'GATE_REQUIRED_FAILED',
        'B02': 'ARTIFACT_DIGEST_MISMATCH',
    }

    def test_a1_guards_survive_the_new_schema(self):
        for sid, code in self.A1_EXPECTATIONS.items():
            with self.subTest(scenario=sid):
                r = verify(build_a2(sid))
                self.assertEqual(r['machine_decision'], 'OPEN')
                self.assertIn(code, _codes(r))

    def test_duplicate_raw_signal_identity(self):
        c = build_a2('N01')
        c['raw_signals'].append(copy.deepcopy(c['raw_signals'][0]))
        r = verify(reseal(c))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A1_DUPLICATE_RAW_ID', _codes(r))


if __name__ == '__main__':
    unittest.main()
