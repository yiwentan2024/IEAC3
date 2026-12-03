"""Contract-code checks over the C-series synthetic variants.

Each check pins one failure code to its single-factor variant. Numbering
follows the C-series in scenarios/a2_cases.py and does not reuse the frozen
M-ids. C05/C16 pin the two positive paths: a legal non-adjacent successor and a
valid independent-attribution exclusion.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scenarios.a2_cases import build_a2, EXPECTED
from verifier.closure_audit import verify

C_SERIES = tuple(f'C{i:02d}' for i in range(1, 18))


class ContractCodeChecks(unittest.TestCase):
    def test_c_series_single_factor_variants(self):
        for sid in C_SERIES:
            with self.subTest(variant=sid):
                r = verify(build_a2(sid))
                machine, evidence, codes = EXPECTED[sid]
                self.assertEqual(r['machine_decision'], machine)
                self.assertEqual(r['evidence_status'], evidence)
                self.assertTrue(set(codes).issubset(set(r['failure_codes'])))

    def test_c05_non_adjacent_successor_is_legal(self):
        r = verify(build_a2('C05'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'COMPLETED')
        self.assertTrue(r['audit_closed_as_of'])

    def test_c16_valid_independent_attribution_excludes_finding(self):
        r = verify(build_a2('C16'))
        self.assertEqual(r['machine_decision'], 'CLOSED')
        self.assertEqual(r['evidence_status'], 'NOT_APPLICABLE')
        self.assertEqual(len(r['attribution_exclusions']), 1)
        self.assertEqual(r['attribution_exclusions'][0]['finding_id'], 'F-01')

    def test_c06_unsupported_relation_is_nfi(self):
        r = verify(build_a2('C06'))
        self.assertEqual(r['evidence_status'], 'NFI')
        self.assertFalse(r['audit_closed_as_of'])

    def test_c12_declared_aggregate_drift_is_detected(self):
        r = verify(build_a2('C12'))
        self.assertEqual(r['machine_decision'], 'OPEN')
        self.assertIn('A2_OBLIGATION_AGGREGATION_INVALID', r['failure_codes'])


if __name__ == '__main__':
    unittest.main()
