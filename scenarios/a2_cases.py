"""Build A2-case-2 synthetic cases for the repaired contract.

The base case is the old controlled source episode with a full input binding.
Target-side variants populate the episode, requirement, typed path and raw unit
run records so the verifier can recompute closure instead of trusting booleans.
Every case here is synthetic; none originates from an archived run.
"""
from __future__ import annotations
import copy
import hashlib

from verifier.closure_audit import sha

CUTOFF = '2026-10-19T10:00:00Z'
AUDIT = '2026-10-21T12:00:00Z'
TARGET_CUTOFF = '2026-10-20T09:00:00Z'
TARGET_VERIFIED = '2026-10-20T10:00:00Z'
SOURCE_ARTIFACT = 'sha256:' + 'a1' * 32

TEST_IDS = ['tests.test_service.HealthTests.test_health_ok',
            'tests.test_service.HealthTests.test_ready',
            'tests.test_service.VersionTests.test_version']


def coverage_block(exit_code=0, failures=0, errors=0, skips=0, tests_run=3,
                   test_ids=None, command='python -m unittest discover -s tests -v'):
    stdout = '\n'.join(f'{tid} ... ok' for tid in (test_ids or TEST_IDS))
    return {
        'command': command,
        'exit_code': exit_code,
        'tests_run': tests_run,
        'test_ids': list(TEST_IDS if test_ids is None else test_ids),
        'failures': failures,
        'errors': errors,
        'skips': skips,
        'stdout_path': 'evidence/target/unit-verbose.txt',
        'stdout_sha256': 'sha256:' + hashlib.sha256(stdout.encode()).hexdigest(),
    }


def _gates(base='2026-10-20T08:40:00Z'):
    return [{'gate_id': 'unit', 'required': True, 'status': 'PASS', 'evaluated_at': base},
            {'gate_id': 'scan', 'required': True, 'status': 'PASS',
             'evaluated_at': '2026-10-20T08:45:00Z'}]


def _episode(episode_id, commit, cutoff, released_at, artifact, parent=None,
             gates=None, coverage=None):
    service = 'closure-service'
    manifest = {'artifact': 'dist/app.pyz', 'sha256': artifact, 'source_commit': commit}
    snapshot = {'release_id': episode_id, 'artifact_sha256': artifact,
                'policy_version': 'P-1', 'generated_at': released_at, 'service': service}
    return {
        'episode_id': episode_id, 'service_id': service, 'commit': commit,
        'cutoff': cutoff, 'released_at': released_at,
        'parent_episode_ids': list(parent or []),
        'snapshot': {'payload': snapshot, 'sha256': sha(snapshot)},
        'manifest': {'payload': manifest, 'sha256': sha(manifest)},
        'coverage': coverage or coverage_block(),
        'gates': gates if gates is not None else _gates(),
        'policy_version': 'P-1',
    }


def base_case_a2():
    raw, disp, cands = [], [], []
    for ix, (sid, tm) in enumerate([('SIG-001', '09:10:00'), ('SIG-002', '09:15:00'),
                                    ('SIG-003', '09:20:00')]):
        payload = {'workflow_step': 'stage-health', 'signal_no': ix + 1, 'check': 'pass'}
        raw.append({'signal_id': sid, 'source_id': 'ci-health', 'event_time': f'2026-10-19T{tm}Z',
                    'ingest_time': f'2026-10-19T{tm}Z', 'payload': payload,
                    'payload_sha256': sha(payload)})
        disp.append({'disposition_id': f'DISP-{ix+1:03d}', 'signal_id': sid,
                     'decision': 'RESOLVED', 'decision_time': '2026-10-19T09:30:00Z',
                     'actor': 'qa', 'authorized': True, 'effective': True,
                     'reason': 'explicit health PASS'})
        cands.append({'candidate_id': f'C-{ix+1:03d}', 'signal_id': sid,
                      'disposition_id': f'DISP-{ix+1:03d}', 'state': 'RESOLVED'})
    gates = [{'gate_id': 'unit', 'required': True, 'status': 'PASS',
              'evaluated_at': '2026-10-19T09:40:00Z'},
             {'gate_id': 'scan', 'required': True, 'status': 'PASS',
              'evaluated_at': '2026-10-19T09:42:00Z'},
             {'gate_id': 'staging', 'required': True, 'status': 'PASS',
              'evaluated_at': '2026-10-19T09:45:00Z'}]
    frozen = {'release_id': 'LAB-R1', 'cutoff': CUTOFF, 'policy_version': 'P-1',
              'artifact_reference': SOURCE_ARTIFACT}
    case = {
        'schema_version': 'A2-case-2', 'release_id': 'LAB-R1',
        'source_cutoff': CUTOFF, 'audit_time': AUDIT,
        'policy': {'version': 'P-1', 'waivable_gates': ['scan'],
                   'waiver_approvers': ['release-manager'], 'exclusion_authorities': ['qa-lead']},
        'scope': {'service_id': 'closure-service', 'approved_sources': ['ci-health'],
                  'finding_observation_complete': True,
                  'collector_attestation': {'complete': True,
                                            'query_rule_hash': 'sha256:declared-collection-rule',
                                            'collector_version': 'e2-lab-v3',
                                            'source_type': 'CONTROLLED_SELF_ATTESTED',
                                            'inventory_sha256': ''}},
        'raw_signals': raw, 'dispositions': disp, 'candidates': cands, 'gates': gates,
        'artifact': {'expected_sha256': SOURCE_ARTIFACT, 'deployed_sha256': SOURCE_ARTIFACT},
        'snapshot': {'frozen_payload': frozen, 'frozen_sha256': sha(frozen),
                     'current_payload': copy.deepcopy(frozen),
                     'frozen_at': '2026-10-19T09:55:00Z'},
        'episodes': [_episode('LAB-R1', 'commit-source-1', CUTOFF, CUTOFF, SOURCE_ARTIFACT,
                              gates=gates, coverage=coverage_block())],
        'requirements': [], 'changes': [], 'builds': [], 'test_runs': [],
        'artifacts': [], 'release_decisions': [], 'selected_paths': [],
        'attributions': [], 'findings': [],
        'time_model': 'A2_SYNTHETIC_CONTROLLED',
    }
    case['scope']['collector_attestation']['inventory_sha256'] = sha(raw)
    return case


def _add_target(case, slot='F-01', target_id='LAB-R2', commit='commit-target-2',
                parent=None, gates=None, coverage=None,
                artifact='sha256:' + 'b2' * 32,
                verified_at=TARGET_VERIFIED, declared=None, due_at='2026-10-20T12:00:00Z',
                observed_at='2026-10-19T12:00:00Z',
                requirement_id=None, requirement_revision=2,
                accepted_at='2026-10-19T14:00:00Z'):
    """Populate one finding and its complete target evidence chain."""
    if parent is None:
        parent = ['LAB-R1']
    if requirement_id is None:
        requirement_id = f'REQ-{slot}-r2'
    ep = _episode(target_id, commit, TARGET_CUTOFF, TARGET_CUTOFF, artifact,
                  parent=parent, gates=gates, coverage=coverage)
    case['episodes'].append(ep)
    req = {'requirement_id': requirement_id, 'revision': requirement_revision,
           'created_by_finding_id': slot, 'created_at': '2026-10-19T13:00:00Z',
           'accepted_revision': requirement_revision, 'accepted_at': accepted_at,
           'accepted_by': 'release-manager', 'status': 'ACCEPTED'}
    change = {'change_id': f'CHG-{slot}', 'requirement_id': requirement_id,
              'requirement_revision': requirement_revision, 'commit': commit,
              'merged_at': '2026-10-19T15:00:00Z'}
    build = {'build_id': f'BUILD-{slot}', 'change_ids': [f'CHG-{slot}'],
             'built_at': '2026-10-19T16:00:00Z',
             'manifest_sha256': ep['manifest']['sha256']}
    test = {'test_run_id': f'TEST-{slot}', 'build_id': f'BUILD-{slot}',
            'command': ep['coverage']['command'],
            'started_at': '2026-10-19T16:30:00Z', 'finished_at': '2026-10-19T16:35:00Z',
            'exit_code': ep['coverage']['exit_code'], 'tests_run': ep['coverage']['tests_run'],
            'test_ids': list(ep['coverage']['test_ids']),
            'failures': ep['coverage']['failures'], 'errors': ep['coverage']['errors'],
            'skips': ep['coverage']['skips'],
            'stdout_path': ep['coverage']['stdout_path'],
            'stdout_sha256': ep['coverage']['stdout_sha256']}
    art = {'artifact_id': f'ART-{slot}', 'build_id': f'BUILD-{slot}', 'name': 'app.pyz',
           'size': 1024, 'sha256': artifact}
    decision = {'decision_id': f'DEC-{slot}', 'episode_id': target_id,
                'change_ids': [f'CHG-{slot}'], 'artifact_id': f'ART-{slot}',
                'approved_at': '2026-10-19T17:00:00Z', 'approved_by': 'release-manager'}
    path = {'path_id': f'PATH-{slot}', 'requirement_id': requirement_id,
            'requirement_revision': requirement_revision,
            'change_ids': [f'CHG-{slot}'], 'build_id': f'BUILD-{slot}',
            'test_run_id': f'TEST-{slot}', 'artifact_id': f'ART-{slot}',
            'decision_id': f'DEC-{slot}',
            'edges': ['implements', 'triggers', 'evaluated_by', 'produces',
                      'includes', 'approves']}
    case['requirements'].append(req)
    case['changes'].append(change)
    case['builds'].append(build)
    case['test_runs'].append(test)
    case['artifacts'].append(art)
    case['release_decisions'].append(decision)
    case['selected_paths'].append(path)
    if declared is None:
        declared = {k: True for k in ('manifest_complete', 'coverage_complete',
                                      'selected_path_valid', 'closed', 'test_passed')}
    case['findings'].append({
        'finding_id': slot, 'observed_at': observed_at,
        'source_release_id': 'LAB-R1',
        'requirement_link': {'requirement_id': requirement_id,
                             'created_by_finding_id': slot,
                             'requirement_revision': requirement_revision},
        'target': {'episode_id': target_id, 'path_id': f'PATH-{slot}',
                   'due_at': due_at, 'verified_at': verified_at,
                   'declared': declared},
    })
    return case


def add_obligation(case, slot, **kwargs):
    """Append one more finding/requirement/path chain to a case."""
    return _add_target(case, slot=slot, **kwargs)


def _seal(case):
    """Attach the pinned input binding."""
    sections = ('raw_signals', 'dispositions', 'candidates', 'gates',
                'policy', 'scope', 'artifact', 'snapshot')
    manifest = [{'name': name, 'sha256': sha(case.get(name))} for name in sections]
    case['input_binding'] = {'manifest': manifest, 'sha256': sha(manifest)}
    return case


def reseal(case):
    """Re-pin the input binding after a deliberate in-memory mutation."""
    case.pop('input_binding', None)
    return _seal(case)


def _source_only(sid):
    case = base_case_a2()
    if sid == 'N02':
        g = case['gates'][1]
        g['status'] = 'WAIVED'
        g['waiver'] = {'approved_by': 'release-manager', 'approved_at': '2026-10-19T09:41:00Z'}
    elif sid == 'A101':
        case['dispositions'] = [x for x in case['dispositions'] if x['signal_id'] != 'SIG-002']
    elif sid == 'A102':
        dup = copy.deepcopy(case['dispositions'][1])
        dup['disposition_id'] = 'DISP-DUP'
        case['dispositions'].append(dup)
    elif sid == 'A103':
        case['dispositions'][1]['decision'] = 'UNRESOLVED'
        case['candidates'][1]['state'] = 'OPEN'
    elif sid == 'A104':
        case['dispositions'][1].update({'decision': 'AUTHORIZED_EXCLUDED',
                                        'actor': 'new-intern', 'authorized': False})
        case['candidates'][1]['state'] = 'EXCLUDED'
    elif sid == 'A105':
        case['raw_signals'][1]['payload']['injected_mutation'] = 'payload_changed_but_digest_kept'
    elif sid == 'A201':
        case['raw_signals'][1]['event_time'] = case['audit_time']
        case['raw_signals'][1]['ingest_time'] = case['audit_time']
    elif sid == 'A204':
        case['snapshot']['current_payload']['artifact_reference'] = 'sha256:unauthorized-rewrite'
    elif sid == 'U01':
        case['scope']['collector_attestation'].update({'complete': False,
                                                       'query_rule_hash': None})
    elif sid == 'B01':
        case['gates'][0]['status'] = 'FAIL'
    elif sid == 'B02':
        case['artifact']['deployed_sha256'] = 'sha256:changed-after-signature'
    elif sid == 'N01':
        pass
    else:
        raise ValueError(sid)
    case['scope']['collector_attestation']['inventory_sha256'] = sha(case['raw_signals'])
    return case


def build_a2(sid):
    """Return one A2-case-2 variant. Synthetic cases only."""
    if sid in ('N01', 'N02', 'A101', 'A102', 'A103', 'A104', 'A105', 'A201',
               'A204', 'U01', 'B01', 'B02'):
        return _seal(_source_only(sid))
    case = base_case_a2()
    if sid == 'N03':
        _add_target(case)
    elif sid == 'A202':
        _add_target(case)
        case['requirements'][0]['created_by_finding_id'] = 'F-WRONG'
        case['findings'][0]['requirement_link']['created_by_finding_id'] = 'F-WRONG'
    elif sid == 'A203':
        cov = coverage_block(exit_code=1, failures=1)
        _add_target(case, coverage=cov, gates=_gates(),
                    declared={'manifest_complete': True, 'coverage_complete': False,
                              'selected_path_valid': True, 'closed': False,
                              'test_passed': False})
        case['test_runs'][0].update({'exit_code': 1, 'failures': 1, 'stdout_sha256':
                                     cov['stdout_sha256']})
    elif sid == 'U02':
        _add_target(case)
        case['findings'][0]['source_release_id'] = None
    elif sid == 'C01':
        _add_target(case)
        case['requirements'][0]['requirement_id'] = 'REQ-F-01-r2'
        case['findings'][0]['requirement_link']['requirement_id'] = 'REQ-ARBITRARY-999'
    elif sid == 'C02':
        _add_target(case)
        case['findings'][0]['target']['episode_id'] = 'LAB-R1'
    elif sid == 'C03':
        _add_target(case, verified_at='2026-10-19T11:00:00Z')
    elif sid == 'C04':
        _add_target(case)
        case['findings'][0]['source_release_id'] = 'LAB-OTHER-RELEASE'
    elif sid == 'C05':
        intermediate = _episode('LAB-R1b', 'commit-intermediate', '2026-10-19T18:00:00Z',
                                '2026-10-19T18:00:00Z', 'sha256:' + 'c3' * 32,
                                parent=['LAB-R1'],
                                gates=[{'gate_id': 'unit', 'required': True, 'status': 'PASS',
                                        'evaluated_at': '2026-10-19T17:40:00Z'}],
                                coverage=coverage_block())
        case['episodes'].append(intermediate)
        _add_target(case, target_id='LAB-R3', commit='commit-target-3',
                    parent=['LAB-R1b'])
        case['release_decisions'][0]['episode_id'] = 'LAB-R3'
    elif sid == 'C06':
        _add_target(case, parent=['LAB-R1', 'LAB-RX'])
    elif sid == 'C07':
        _add_target(case, declared={'manifest_complete': True, 'coverage_complete': True,
                                     'selected_path_valid': True, 'closed': True,
                                     'test_passed': False})
    elif sid == 'C08':
        cov = coverage_block(skips=1)
        _add_target(case, coverage=cov)
        case['test_runs'][0].update({'skips': 1})
    elif sid == 'C09':
        _add_target(case)
        case['episodes'][1]['coverage']['stdout_sha256'] = 'sha256:not-a-digest'
        case['test_runs'][0]['stdout_sha256'] = 'sha256:not-a-digest'
    elif sid == 'C10':
        _seal(case)
        case['gates'][0]['status'] = 'FAIL'
        return case
    elif sid == 'C11':
        _add_target(case)
        _seal(case)
        case['stored_historical'] = {'closed': False, 'cutoff': CUTOFF}
        return case
    elif sid == 'C12':
        _add_target(case)
        _seal(case)
        case['declared_aggregate'] = {'machine_decision': 'CLOSED',
                                      'evidence_status': 'NOT_APPLICABLE',
                                      'obligation_count': 0}
        return case
    elif sid == 'C13':
        _add_target(case)
        case['changes'][0]['requirement_revision'] = 1
    elif sid == 'C14':
        _add_target(case, gates=[])
    elif sid == 'C15':
        _add_target(case)
        case['episodes'][1]['manifest']['payload']['sha256'] = 'sha256:' + 'd4' * 32
    elif sid == 'C16':
        _add_target(case)
        case['findings'][0]['source_release_id'] = 'LAB-OTHER-RELEASE'
        case['attributions'] = [{'finding_id': 'F-01', 'source_release_id': 'LAB-OTHER-RELEASE',
                                 'basis': 'INDEPENDENT_RECORD',
                                 'evidence_ref': 'records/other-release.json',
                                 'evidence_sha256': 'sha256:' + 'ab' * 32,
                                 'recorded_at': '2026-10-20T12:00:00Z'}]
    elif sid == 'C17':
        _add_target(case)
        case['findings'][0]['source_release_id'] = 'LAB-OTHER-RELEASE'
        case['attributions'] = [{'finding_id': 'F-01', 'source_release_id': 'LAB-OTHER-RELEASE',
                                 'basis': 'SELF_DECLARED',
                                 'evidence_ref': 'records/other-release.json',
                                 'evidence_sha256': 'sha256:' + 'ab' * 32,
                                 'recorded_at': '2026-10-20T12:00:00Z'}]
    else:
        raise ValueError(sid)
    return _seal(case)


CASES = ('N01', 'N02', 'N03', 'A101', 'A102', 'A103', 'A104', 'A105', 'A201',
         'A202', 'A203', 'A204', 'U01', 'U02', 'B01', 'B02',
         'C01', 'C02', 'C03', 'C04', 'C05', 'C06', 'C07', 'C08', 'C09', 'C10',
         'C11', 'C12', 'C13', 'C14', 'C15', 'C16', 'C17')

# Design metadata for the successor case manifest. semantic_group names the
# taskbook section 7 group the case primarily exercises; rule_ids name the
# frozen contract rules; expected_h/expected_audit are the designed truth
# values of historical_closed_as_of and audit_closed_as_of.
CASE_META = {
    'N01': {'semantic_group': 'T01', 'rule_ids': 'R03;R04;R10',
            'controlled_change': 'base case: complete observation, no trigger',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'R03 no-trigger proof; S08'},
    'N02': {'semantic_group': 'T01', 'rule_ids': 'R03;R04;R10',
            'controlled_change': 'second required gate is waived by an authorised waver',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'R03 no-trigger proof; S08'},
    'N03': {'semantic_group': 'T01', 'rule_ids': 'R05;R06;R07;R08;R11',
            'controlled_change': 'one completed obligation with a fully typed target path',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'R07 legal successor; S07'},
    'A101': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'effective disposition removed for one raw signal',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'R02 disposition binding; S03'},
    'A102': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'duplicate effective disposition added',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'R02 disposition binding; S03'},
    'A103': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'disposition set UNRESOLVED and candidate left OPEN',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'R02 disposition binding; S03'},
    'A104': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'exclusion performed by an unauthorised actor',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'R02 exclusion authority; S03'},
    'A105': {'semantic_group': 'T16', 'rule_ids': 'R02',
             'controlled_change': 'raw payload mutated while its digest is kept',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'R02 inventory digest; S03'},
    'A201': {'semantic_group': 'T07', 'rule_ids': 'R08',
             'controlled_change': 'signal event and ingest times moved after the source cutoff',
             'expected_h': False, 'expected_audit': False,
             'expected_origin': 'R08 event visibility; S03'},
    'A202': {'semantic_group': 'T03', 'rule_ids': 'R05',
             'controlled_change': 'requirement creator finding id points at a foreign finding',
             'expected_h': True, 'expected_audit': False,
             'expected_origin': 'R05 exact requirement binding; S05'},
    'A203': {'semantic_group': 'T05', 'rule_ids': 'R11',
             'controlled_change': 'target coverage records a failed test run',
             'expected_h': True, 'expected_audit': False,
             'expected_origin': 'R11 recomputed target evidence; S04'},
    'A204': {'semantic_group': 'T11', 'rule_ids': 'R01;R09',
             'controlled_change': 'current snapshot payload rewritten after the freeze',
             'expected_h': True, 'expected_audit': False,
             'expected_origin': 'R09 frozen history; S04'},
    'U01': {'semantic_group': 'T09', 'rule_ids': 'R03',
            'controlled_change': 'collector attestation marked incomplete',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R03 scope attestation; S11'},
    'U02': {'semantic_group': 'T08', 'rule_ids': 'R03;R04',
            'controlled_change': 'finding source release attribution removed',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R04 attribution; S05'},
    'B01': {'semantic_group': 'T16', 'rule_ids': 'R02',
            'controlled_change': 'required source gate set to FAIL',
            'expected_h': False, 'expected_audit': False,
            'expected_origin': 'R02 gate binding; S03'},
    'B02': {'semantic_group': 'T16', 'rule_ids': 'R02',
            'controlled_change': 'deployed artifact digest changed after signing',
            'expected_h': False, 'expected_audit': False,
            'expected_origin': 'R02 artifact binding; S03'},
    'C01': {'semantic_group': 'T02', 'rule_ids': 'R05',
            'controlled_change': 'requirement link rewritten to an arbitrary id',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R05 exact requirement; S05'},
    'C02': {'semantic_group': 'T02', 'rule_ids': 'R07',
            'controlled_change': 'target episode id set to the source episode',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R07 target episode; S04'},
    'C03': {'semantic_group': 'T02', 'rule_ids': 'R08',
            'controlled_change': 'target verification time set before the finding',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R08 time visibility; S04'},
    'C04': {'semantic_group': 'T02', 'rule_ids': 'R03;R04',
            'controlled_change': 'finding claims an unrelated release with no attribution record',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R04 attribution; S05'},
    'C05': {'semantic_group': 'T01', 'rule_ids': 'R05;R06;R07;R08;R10;R11',
            'controlled_change': 'legal non-adjacent successor two episodes later',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'R07 legal successor; S07'},
    'C06': {'semantic_group': 'T04', 'rule_ids': 'R07',
            'controlled_change': 'target parent list includes a parallel release',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R07 successor relation; S05'},
    'C07': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'declared test_passed false against green raw coverage',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R11 declaration comparison; S04'},
    'C08': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'target coverage contains one skipped test',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R11 coverage recompute; S04'},
    'C09': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'coverage stdout digest is malformed',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R11 unit run validation; S04'},
    'C10': {'semantic_group': 'T12', 'rule_ids': 'R02',
            'controlled_change': 'required gate flipped to FAIL after the binding seal',
            'expected_h': False, 'expected_audit': False,
            'expected_origin': 'R02 content drift; S03'},
    'C11': {'semantic_group': 'T11', 'rule_ids': 'R01;R09',
            'controlled_change': 'stored historical result says closed=false against recompute true',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R01 recompute comparison; S02'},
    'C12': {'semantic_group': 'T10', 'rule_ids': 'R10',
            'controlled_change': 'declared aggregate claims CLOSED with zero obligations',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R10 aggregation; S04'},
    'C13': {'semantic_group': 'T06', 'rule_ids': 'R06',
            'controlled_change': 'selected change carries revision 1 against accepted revision 2',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R06 exact revision path; S04'},
    'C14': {'semantic_group': 'T05', 'rule_ids': 'R07',
            'controlled_change': 'target episode carries no gate evidence',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R07 target gates; S05'},
    'C15': {'semantic_group': 'T05', 'rule_ids': 'R11',
            'controlled_change': 'target manifest payload digest drifts from its record',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R11 manifest validation; S04'},
    'C16': {'semantic_group': 'T09', 'rule_ids': 'R03;R04',
            'controlled_change': 'evidence-backed unrelated attribution excludes the finding',
            'expected_h': True, 'expected_audit': True,
            'expected_origin': 'R04 documented exclusion; S08'},
    'C17': {'semantic_group': 'T09', 'rule_ids': 'R03;R04',
            'controlled_change': 'attribution basis is self-declared only',
            'expected_h': True, 'expected_audit': False,
            'expected_origin': 'R04 attribution evidence; S04'},
}

CONTROLLED_CASES = CASES[:16]

# Design expectations: (machine_decision, evidence_status, primary_codes).
EXPECTED = {
    'N01': ('CLOSED', 'NOT_APPLICABLE', []),
    'N02': ('CLOSED', 'NOT_APPLICABLE', []),
    'N03': ('CLOSED', 'COMPLETED', []),
    'A101': ('OPEN', 'OPEN', ['A1_EFFECTIVE_DISPOSITION_COUNT']),
    'A102': ('OPEN', 'OPEN', ['A1_EFFECTIVE_DISPOSITION_COUNT']),
    'A103': ('OPEN', 'OPEN', ['A1_UNRESOLVED_SIGNAL', 'A1_CANDIDATE_UNRESOLVED']),
    'A104': ('OPEN', 'OPEN', ['A1_UNAUTHORIZED_EXCLUSION']),
    'A105': ('OPEN', 'OPEN', ['A1_SIGNAL_DIGEST_INVALID']),
    'A201': ('OPEN', 'OPEN', ['A1_LATE_SIGNAL']),
    'A202': ('OPEN', 'NFI', ['A2_FINDING_REQUIREMENT_INVALID']),
    'A203': ('OPEN', 'OPEN', ['A2_TARGET_COVERAGE_INVALID']),
    'A204': ('OPEN', 'OPEN', ['A2_FROZEN_SNAPSHOT_REWRITE']),
    'U01': ('OPEN', 'NFI', ['A1_SCOPE_NOT_ATTESTED']),
    'U02': ('OPEN', 'NFI', ['A2_UNRESOLVED_SOURCE_ATTRIBUTION']),
    'B01': ('OPEN', 'OPEN', ['GATE_REQUIRED_FAILED']),
    'B02': ('OPEN', 'OPEN', ['ARTIFACT_DIGEST_MISMATCH']),
    'C01': ('OPEN', 'NFI', ['A2_REQUIREMENT_NOT_FOUND']),
    'C02': ('OPEN', 'OPEN', ['A2_TARGET_SAME_AS_SOURCE']),
    'C03': ('OPEN', 'OPEN', ['A2_TARGET_VERIFICATION_PRECEDES_FINDING']),
    'C04': ('OPEN', 'NFI', ['A2_ATTRIBUTION_UNVERIFIED']),
    'C05': ('CLOSED', 'COMPLETED', []),
    'C06': ('OPEN', 'NFI', ['A2_TARGET_RELATION_UNSUPPORTED']),
    'C07': ('OPEN', 'OPEN', ['A2_TARGET_DECLARATION_MISMATCH']),
    'C08': ('OPEN', 'OPEN', ['A2_TARGET_COVERAGE_INVALID']),
    'C09': ('OPEN', 'OPEN', ['A2_TARGET_UNIT_RUN_INVALID']),
    'C10': ('OPEN', 'OPEN', ['GATE_REQUIRED_FAILED', 'A2_INPUT_BINDING_INVALID']),
    'C11': ('OPEN', 'OPEN', ['A2_HISTORICAL_RECOMPUTE_MISMATCH']),
    'C12': ('OPEN', 'NFI', ['A2_OBLIGATION_AGGREGATION_INVALID']),
    'C13': ('OPEN', 'OPEN', ['A2_REQUIREMENT_REVISION_MISMATCH']),
    'C14': ('OPEN', 'NFI', ['A2_TARGET_GATES_MISSING']),
    'C15': ('OPEN', 'OPEN', ['A2_TARGET_MANIFEST_INVALID']),
    'C16': ('CLOSED', 'NOT_APPLICABLE', []),
    'C17': ('OPEN', 'OPEN', ['A2_UNRELATED_ATTRIBUTION_INVALID']),
}
