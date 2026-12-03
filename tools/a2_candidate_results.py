"""Write per-case candidate outputs for the delivery package.

Each synthetic A2-case-2 variant is built in-process, audited by the candidate
verifier, and written verbatim (case.json + result.json) under the caller-
supplied output directory. No network or GitHub execution is involved.
"""
import argparse
import csv
import json
from pathlib import Path

from scenarios.a2_cases import CASE_META, CASES, EXPECTED, base_case_a2, build_a2
from verifier.closure_audit import sha, verify

MANIFEST_COLUMNS = [
    'case_id', 'semantic_group', 'source_case_id', 'source_case_sha256',
    'controlled_change', 'source_release_id', 'target_episode_id',
    'source_cutoff', 'target_cutoff', 'audit_time', 'rule_ids',
    'expected_machine_decision', 'expected_historical_closed',
    'expected_audit_closed', 'expected_evidence_status', 'expected_primary_codes',
    'expected_origin', 'actual_output_path', 'result', 'run_id',
]


def manifest_row(sid, case, match, rel_prefix, run_id, base_sha):
    meta = CASE_META[sid]
    machine, evidence, codes = EXPECTED[sid]
    target = (case.get('findings') or [{}])[0].get('target') or {}
    target_id = target.get('episode_id', '')
    target_cutoff = ''
    for ep in case.get('episodes', []):
        if ep.get('episode_id') == target_id:
            target_cutoff = ep.get('cutoff', '')
    return {
        'case_id': sid,
        'semantic_group': meta['semantic_group'],
        'source_case_id': 'A2-base',
        'source_case_sha256': base_sha,
        'controlled_change': meta['controlled_change'],
        'source_release_id': case.get('release_id', ''),
        'target_episode_id': target_id,
        'source_cutoff': case.get('source_cutoff', ''),
        'target_cutoff': target_cutoff,
        'audit_time': case.get('audit_time', ''),
        'rule_ids': meta['rule_ids'],
        'expected_machine_decision': machine,
        'expected_historical_closed': str(meta['expected_h']).lower(),
        'expected_audit_closed': str(meta['expected_audit']).lower(),
        'expected_evidence_status': evidence,
        'expected_primary_codes': ';'.join(codes),
        'expected_origin': meta['expected_origin'],
        'actual_output_path': f'{rel_prefix}/{sid}/result.json',
        'result': 'match' if match else 'mismatch',
        'run_id': run_id,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', required=True)
    ap.add_argument('--run-id', default='local', help='generation label recorded in the manifest')
    ap.add_argument('--rel-prefix', default='results/repaired_candidate',
                    help='package-relative prefix for actual_output_path')
    args = ap.parse_args()
    out = Path(args.out).resolve()
    base_sha = sha(base_case_a2())
    rows = []
    manifest_rows = []
    for sid in CASES:
        case = build_a2(sid)
        r = verify(case)
        d = out / sid
        d.mkdir(parents=True, exist_ok=True)
        (d / 'case.json').write_text(
            json.dumps(case, indent=2, sort_keys=True, ensure_ascii=False) + '\n', encoding='utf-8')
        (d / 'result.json').write_text(
            json.dumps(r, indent=2, sort_keys=True, ensure_ascii=False) + '\n', encoding='utf-8')
        machine, evidence, codes = EXPECTED[sid]
        meta = CASE_META[sid]
        match = (r['machine_decision'] == machine and r['evidence_status'] == evidence
                 and set(codes).issubset(set(r['failure_codes']))
                 and r['historical_closed_as_of'] == meta['expected_h']
                 and r['audit_closed_as_of'] == meta['expected_audit'])
        rows.append({'case_id': sid, 'match': match,
                     'expected': {'machine_decision': machine,
                                  'evidence_status': evidence,
                                  'primary_codes': list(codes),
                                  'historical_closed': meta['expected_h'],
                                  'audit_closed': meta['expected_audit']},
                     'observed': {'machine_decision': r['machine_decision'],
                                  'evidence_status': r['evidence_status'],
                                  'failure_codes': r['failure_codes'],
                                  'historical_closed': r['historical_closed_as_of'],
                                  'audit_closed': r['audit_closed_as_of']}})
        manifest_rows.append(manifest_row(sid, case, match, args.rel_prefix,
                                          args.run_id, base_sha))
    (out / 'index.json').write_text(
        json.dumps({'schema': 'A2-case-2', 'cases': rows}, indent=2, sort_keys=True,
                   ensure_ascii=False) + '\n', encoding='utf-8')
    with open(out / 'A2_successor_case_manifest.csv', 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=MANIFEST_COLUMNS)
        w.writeheader()
        w.writerows(manifest_rows)
    bad = [x['case_id'] for x in rows if not x['match']]
    print(f'{len(rows)} cases; mismatches: {bad or "none"}')
    return 0 if not bad else 1


if __name__ == '__main__':
    raise SystemExit(main())
