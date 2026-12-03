"""Build the synthetic A2 case set and run the repaired verifier locally.

This suite exercises case construction and verifier output; it does not replace
the liveops/CI executions. Retrospective cases are rebuilt from the committed
records and audited the same way.
"""
import json
from pathlib import Path

from scenarios.a2_cases import build_a2, CASES, EXPECTED
from scenarios.build_case import build, MANIFEST
from verifier.closure_audit import verify


def main():
    root = Path(__file__).resolve().parents[1]
    rows = []
    for sid in CASES:
        r = verify(build_a2(sid))
        machine, evidence, codes = EXPECTED[sid]
        rows.append({'scenario_id': sid, 'execution': 'LOCAL_ONLY',
                     'schema_version': 'A2-case-2',
                     'pass': (r['machine_decision'] == machine
                              and r['evidence_status'] == evidence
                              and set(codes).issubset(r['failure_codes'])),
                     'expected': {'machine_decision': machine,
                                  'evidence_status': evidence,
                                  'primary_codes': codes},
                     'observed': {'machine_decision': r['machine_decision'],
                                  'evidence_status': r['evidence_status'],
                                  'failure_codes': r['failure_codes']},
                     'historical_closed': r['historical_closed_as_of'],
                     'audit_closed': r['audit_closed_as_of']})
    for scene in MANIFEST['scenarios']:
        if scene['source'] == 'CONTROLLED':
            continue
        sid = scene['id']
        case = build(sid)
        out = verify(case)
        rows.append({'scenario_id': sid, 'execution': 'RETRO_AUDIT',
                     'decision': out['machine_decision'],
                     'codes': out['failure_codes']})
    p = root / 'runs' / 'local_e2_design_smoke.json'
    p.parent.mkdir(exist_ok=True)
    p.write_text(json.dumps({'warning': 'local smoke output only', 'rows': rows},
                            indent=2) + '\n')
    print('\n'.join(f"{r['scenario_id']} {r['execution']} {r.get('pass')}" for r in rows))
    print('Written:', p)
    return 0 if all(r.get('pass') for r in rows if r.get('pass') is not None) else 2


if __name__ == '__main__':
    raise SystemExit(main())
