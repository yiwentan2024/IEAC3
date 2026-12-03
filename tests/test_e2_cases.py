"""Design smoke for the sixteen controlled cases and real-data guards (v2).

The sixteen scenario ids are mapped onto A2-case-2 synthetic variants; the
expectation table lives next to the builders in scenarios/a2_cases.py.
Real-data retrospective cases still build from the owner records through the
legacy builder, which remains readable input but cannot close target Findings.
"""
import unittest
from scenarios.a2_cases import build_a2, CONTROLLED_CASES, EXPECTED
from verifier.closure_audit import verify


class DesignSmoke(unittest.TestCase):
    def test_sixteen_controlled_design_cases(self):
        for sid in CONTROLLED_CASES:
            with self.subTest(scenario_id=sid):
                r = verify(build_a2(sid))
                machine, evidence, codes = EXPECTED[sid]
                self.assertEqual(r['machine_decision'], machine)
                self.assertEqual(r['evidence_status'], evidence)
                self.assertTrue(set(codes).issubset(set(r['failure_codes'])))

    def test_a204_cannot_rewrite_historical_snapshot(self):
        r = verify(build_a2('A204'))
        self.assertTrue(r['historical_closed_as_of'])
        self.assertFalse(r['audit_closed_as_of'])

    def test_missing_binding_does_not_vanish(self):
        r = verify(build_a2('A202'))
        self.assertEqual(len(r['obligations']), 1)
        self.assertEqual(r['obligations'][0]['status'], 'NFI')

    def test_evidence_insufficiency_distinct_from_violation(self):
        r = verify(build_a2('U01'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        scope = [x for x in r['audit_failures'] if x['code'] == 'A1_SCOPE_NOT_ATTESTED']
        self.assertEqual(scope[0]['evidence_status'], 'NFI')
        self.assertEqual(r['evidence_status'], 'NFI')

    def test_legacy_summary_cases_cannot_close_target_findings(self):
        from scenarios.build_case import build
        r = verify(build('N03'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertIn('A2_TARGET_EVIDENCE_INSUFFICIENT', r['failure_codes'])

    def test_real_data_cases_require_source_records(self):
        import unittest.mock as mk
        from pathlib import Path as _P
        from scenarios.build_case import build
        for sid in ('ZH-R2', 'ZH-R3', 'ZH-R4'):
            with self.subTest(sid=sid):
                with mk.patch('scenarios.build_case.ZH_RECORDS', new=_P('/nonexistent/records.xlsx')):
                    with self.assertRaises(RuntimeError):
                        build(sid)
                c = build(sid)
                self.assertEqual(c['time_model'], 'OWNER_RECORDS_RETROSPECTIVE')
                self.assertEqual(c['scope']['collector_attestation']['source_type'],
                                 'OWNER_DECLARED_EXPORT')
