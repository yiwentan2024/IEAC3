"""Dual-timepoint closure audit verifier: audits whether release obligations
are closed by evidence that existed before cutoff. No external dependencies.

A2 contract v2: target closure is recomputed from raw records (episode, exact
requirement revision, typed selected path and archived unit run) instead of
trusting declared booleans. Legacy E2-case-1 inputs stay readable, but a target
Finding cannot close from the old summary shape alone.
"""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

VERSION = 'closure-audit-verifier-0.5.0'
PARENT_VERSION = 'closure-audit-verifier-0.4.0'
PARENT_SHA256 = 'sha256:684973ce2b15949756925196a70d7168fbfd0d1026ece52bc2e1e207696c73e1'
V2_SCHEMA = 'A2-case-2'
LEGACY_SCHEMAS = ('E2-case-1', 'liveops-case-1')
SOURCE_BINDING_SECTIONS = ('raw_signals', 'dispositions', 'candidates', 'gates',
                           'policy', 'scope', 'artifact', 'snapshot')
PATH_EDGES = ('implements', 'triggers', 'evaluated_by', 'produces', 'includes', 'approves')
TARGET_BOOLEANS = ('manifest_complete', 'coverage_complete', 'selected_path_valid',
                   'closed', 'test_passed')


class UnsupportedSchema(ValueError):
    """schema_version is not one this implementation may decide."""


def canonical_bytes(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')

def sha(obj):
    return 'sha256:' + hashlib.sha256(canonical_bytes(obj)).hexdigest()

def when(s):
    if not isinstance(s, str):
        raise ValueError('timestamp must be ISO8601 string')
    value = dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
    if value.utcoffset() is None:
        raise ValueError('timezone offset is required')
    return value.astimezone(dt.timezone.utc)

def digest_ok(value):
    if not isinstance(value, str) or not value.startswith('sha256:'):
        return False
    body = value[7:]
    return len(body) == 64 and all(c in '0123456789abcdef' for c in body.lower())

def pinned_unit_command(command):
    """True when the recorded command is the frozen verbose discovery run."""
    if not isinstance(command, str):
        return False
    text = ' '.join(command.split())
    return text.endswith('-m unittest discover -s tests -v') and 'python' in text


def _index(rows, key, registry, fail):
    """Map ids to rows; duplicates, empty ids or non-objects are inconsistent."""
    if not isinstance(rows, list):
        fail('A2_REGISTRY_INCONSISTENT', f'{registry} is not an array', where='audit', evidence='NFI')
        return None
    out = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get(key), str) or not row[key]:
            fail('A2_REGISTRY_INCONSISTENT', f'{registry} entry lacks a usable {key}',
                 where='audit', evidence='NFI')
            return None
        if row[key] in out:
            fail('A2_REGISTRY_INCONSISTENT', f'duplicate {key} {row[key]!r} in {registry}',
                 where='audit', evidence='NFI')
            return None
        out[row[key]] = row
    return out


def coverage_facts(cov):
    """Classify an archived unit-run record. Returns (unit_ok, coverage_ok, problems)."""
    problems = []  # (evidence, code, reason); evidence is OPEN or NFI
    if not isinstance(cov, dict):
        return False, False, [('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                               'episode coverage record is missing')]
    required = ('command', 'exit_code', 'tests_run', 'test_ids',
                'failures', 'errors', 'skips', 'stdout_path', 'stdout_sha256')
    missing = [k for k in required if k not in cov]
    if missing:
        return False, False, [('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                               f'coverage record lacks fields: {missing}')]
    exit_code, tests_run = cov.get('exit_code'), cov.get('tests_run')
    failures, errors, skips = cov.get('failures'), cov.get('errors'), cov.get('skips')
    test_ids = cov.get('test_ids')
    if not isinstance(exit_code, int) or isinstance(exit_code, bool) or not isinstance(tests_run, int) \
            or isinstance(tests_run, bool) or not isinstance(test_ids, list):
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         'unit run exit code, test count or test id list is mistyped'))
        return False, False, problems
    if not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0
               for x in (failures, errors, skips)):
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         'unit run failure/error/skip counts are mistyped'))
        return False, False, problems
    unit_ok = exit_code == 0 and failures == 0 and errors == 0 and tests_run > 0
    if exit_code != 0 or failures > 0 or errors > 0 or tests_run == 0:
        problems.append(('OPEN', 'A2_TARGET_COVERAGE_INVALID',
                         f'unit run not clean: exit={exit_code} tests={tests_run} '
                         f'failures={failures} errors={errors}'))
    if skips > 0:
        problems.append(('OPEN', 'A2_TARGET_COVERAGE_INVALID', f'unit run skipped {skips} tests'))
    if not pinned_unit_command(cov.get('command')):
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         f"unit command is not the pinned discovery run: {cov.get('command')!r}"))
    ids_ok = (isinstance(test_ids, list) and all(isinstance(x, str) and x for x in test_ids)
              and len(set(test_ids)) == len(test_ids))
    if not ids_ok or len(test_ids) != tests_run:
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         f'executed test ids ({len(test_ids) if isinstance(test_ids, list) else "?"}) '
                         f'do not match tests_run ({tests_run})'))
    stdout_ok = (isinstance(cov.get('stdout_path'), str) and cov['stdout_path']
                 and digest_ok(cov.get('stdout_sha256')))
    if not stdout_ok:
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         'archived unit stdout path or digest is missing or malformed'))
    coverage_ok = unit_ok and skips == 0 and pinned_unit_command(cov.get('command')) \
        and ids_ok and len(test_ids) == tests_run and stdout_ok
    return unit_ok, coverage_ok, problems


def _successor_status(target_ep, source_ep, episodes):
    """Check the derived successor relation on the episode registry.

    Returns (state, reason) where state is OK, SAME, NOT_LEGAL or UNSUPPORTED.
    """
    if target_ep.get('episode_id') == source_ep.get('episode_id') \
            or (target_ep.get('commit') and target_ep.get('commit') == source_ep.get('commit')):
        return 'SAME', 'target episode is the source episode'
    parents = {}
    for eid, ep in episodes.items():
        plist = ep.get('parent_episode_ids') or []
        if not isinstance(plist, list) or any(not isinstance(x, str) for x in plist):
            return 'UNSUPPORTED', f'episode {eid} has a malformed parent list'
        parents[eid] = plist
    if any(len(p) > 1 for p in parents.values()):
        return 'UNSUPPORTED', 'parallel releases or branch merges are not defined in this profile'
    ancestors = set()
    cursor = target_ep['episode_id']
    seen = set()
    while cursor in parents and parents[cursor]:
        if cursor in seen:
            return 'UNSUPPORTED', 'episode parent graph contains a cycle'
        seen.add(cursor)
        cursor = parents[cursor][0]
        ancestors.add(cursor)
    if source_ep['episode_id'] in ancestors:
        pass
    elif not parents.get(target_ep['episode_id']):
        try:
            if when(target_ep['released_at']) <= when(source_ep['cutoff']):
                return 'NOT_LEGAL', 'target was released before the source cutoff'
        except (KeyError, ValueError):
            return 'UNSUPPORTED', 'episode release times are missing or unparseable'
    else:
        return 'NOT_LEGAL', 'target is not a later episode on the source line'
    if source_ep['episode_id'] in parents.get(target_ep['episode_id'], []):
        return 'OK', 'direct successor'
    return 'OK', 'derived successor'


def verify(case):
    """Return auditable result. Unsupported data fail-closed; NFI stays distinct."""
    if not isinstance(case, dict):
        raise ValueError('top-level input must be JSON object')
    schema = case.get('schema_version')
    if schema == V2_SCHEMA:
        v2 = True
    elif schema in LEGACY_SCHEMAS:
        v2 = False
    else:
        raise UnsupportedSchema(f'unsupported schema_version: {schema!r}')
    cutoff = when(case['source_cutoff'])
    audit = when(case['audit_time'])
    if audit < cutoff:
        raise ValueError('audit_time precedes source_cutoff')
    historical = []
    later = []
    obligations = []
    exclusions = []
    def fail(code, reason, where='historical', evidence='OPEN'):
        item = {'code': code, 'reason': reason, 'evidence_status': evidence, 'component': where}
        (historical if where == 'historical' else later).append(item)

    policy = case.get('policy') or {}
    scope = case.get('scope') or {}
    raw = case.get('raw_signals') or []
    disp = case.get('dispositions') or []
    candidates = case.get('candidates') or []
    if not isinstance(raw, list) or not isinstance(disp, list) or not isinstance(candidates, list):
        raise ValueError('raw_signals, dispositions and candidates must be arrays')
    att = scope.get('collector_attestation') or {}
    if att.get('complete') is not True or not att.get('query_rule_hash') or not att.get('collector_version'):
        fail('A1_SCOPE_NOT_ATTESTED','bounded monitored source/window not verifiably declared',where='audit',evidence='NFI')
    if att.get('inventory_sha256') != sha(raw):
        fail('A1_INVENTORY_DIGEST_MISMATCH','raw inventory bytes do not match recorded collection attestation')
    if not scope.get('service_id') or not scope.get('approved_sources'):
        fail('A1_SOURCE_SCOPE_MISSING','service/source scope is missing',evidence='NFI')
    else:
        for r in raw:
            if r.get('source_id') not in scope['approved_sources']:
                fail('A1_UNAPPROVED_SIGNAL_SOURCE', str(r.get('signal_id')))
    ids = [r.get('signal_id') for r in raw]
    if len(set(ids)) != len(ids) or not all(isinstance(x,str) and x for x in ids):
        fail('A1_DUPLICATE_RAW_ID', 'raw signal identities must be unique and nonempty')
    for r in raw:
        sid = r.get('signal_id', '?')
        if r.get('payload_sha256') != sha(r.get('payload')):
            fail('A1_SIGNAL_DIGEST_INVALID', sid)
        try:
            if when(r.get('event_time')) > cutoff or when(r.get('ingest_time')) > cutoff:
                fail('A1_LATE_SIGNAL', sid)
        except ValueError:
            fail('A1_SIGNAL_TIME_INVALID', sid, evidence='NFI')
    for sid in set(ids):
        effective = [d for d in disp if d.get('signal_id') == sid and d.get('effective') is True]
        if len(effective) != 1:
            fail('A1_EFFECTIVE_DISPOSITION_COUNT', f'{sid}: {len(effective)} effective dispositions')
            continue
        d = effective[0]
        try:
            if when(d.get('decision_time')) > cutoff:
                fail('A1_LATE_DISPOSITION',sid)
        except ValueError:
            fail('A1_DISPOSITION_TIME_INVALID',sid,evidence='NFI')
        if d.get('decision') == 'UNRESOLVED':
            fail('A1_UNRESOLVED_SIGNAL',sid)
        elif d.get('decision') == 'AUTHORIZED_EXCLUDED':
            if (d.get('actor') not in policy.get('exclusion_authorities', []) or
                d.get('authorized') is not True or not d.get('reason')):
                fail('A1_UNAUTHORIZED_EXCLUSION',sid)
        elif d.get('decision') != 'RESOLVED':
            fail('A1_INVALID_DISPOSITION',sid)
        cc = [c for c in candidates if c.get('signal_id')==sid]
        if len(cc) != 1 or cc[0].get('disposition_id') != d.get('disposition_id'):
            fail('A1_CANDIDATE_MAPPING_INVALID',sid)
        elif cc[0].get('state') not in ('RESOLVED','EXCLUDED'):
            fail('A1_CANDIDATE_UNRESOLVED',sid)
    for d in disp:
        if d.get('signal_id') not in ids:
            fail('A1_ORPHAN_DISPOSITION',str(d.get('signal_id')))
    for c in candidates:
        if c.get('signal_id') not in ids:
            fail('A1_ORPHAN_CANDIDATE',str(c.get('signal_id')))
    gates = case.get('gates') or []
    if not gates:
        fail('POLICY_GATES_MISSING','no gate evidence',evidence='NFI')
    for g in gates:
        if g.get('required') is False:
            continue
        try:
            late = when(g.get('evaluated_at')) > cutoff
        except ValueError:
            late = True
        if late:
            fail('GATE_POST_CUTOFF',str(g.get('gate_id')))
        status = g.get('status')
        if status == 'PASS':
            continue
        if status == 'WAIVED':
            waiver = g.get('waiver') or {}
            try:
                timing_ok = when(waiver['approved_at']) <= cutoff
            except (ValueError,KeyError):
                timing_ok = False
            if not (g.get('gate_id') in policy.get('waivable_gates',[]) and
                    waiver.get('approved_by') in policy.get('waiver_approvers',[]) and timing_ok):
                fail('GATE_WAIVER_INVALID',str(g.get('gate_id')))
        else:
            fail('GATE_REQUIRED_FAILED',f"{g.get('gate_id')}={status}")
    artifact = case.get('artifact') or {}
    if artifact.get('expected_sha256') != artifact.get('deployed_sha256') or not artifact.get('expected_sha256'):
        fail('ARTIFACT_DIGEST_MISMATCH','deployed artifact digest differs from pinned build')
    snapshot = case.get('snapshot') or {}
    frozen = snapshot.get('frozen_payload')
    if not isinstance(frozen,dict) or snapshot.get('frozen_sha256') != sha(frozen):
        fail('HISTORICAL_SNAPSHOT_INVALID','frozen snapshot digest missing or invalid',evidence='NFI')
    else:
        if snapshot.get('current_payload') != frozen:
            # Later snapshot rewrite attempt must NOT change past immutable H.
            fail('A2_FROZEN_SNAPSHOT_REWRITE','observed snapshot differs from frozen source',where='audit')
        try:
            if when(snapshot.get('frozen_at')) > cutoff:
                fail('HISTORICAL_SNAPSHOT_AFTER_CUTOFF','snapshot created after decision cutoff',evidence='NFI')
        except ValueError:
            fail('HISTORICAL_FREEZE_TIME_INVALID','no valid freeze time',evidence='NFI')

    binding_info = None
    if v2:
        ib = case.get('input_binding')
        if not isinstance(ib, dict):
            fail('A2_INPUT_BINDING_INVALID', 'input_binding block is missing', evidence='NFI')
        else:
            manifest = ib.get('manifest')
            entries = {}
            if not isinstance(manifest, list) or not digest_ok(ib.get('sha256')):
                fail('A2_INPUT_BINDING_INVALID', 'pinned input manifest or digest is malformed', evidence='NFI')
            else:
                for entry in manifest:
                    if (not isinstance(entry, dict) or not isinstance(entry.get('name'), str)
                            or not digest_ok(entry.get('sha256')) or entry['name'] in entries):
                        fail('A2_INPUT_BINDING_INVALID', 'pinned input manifest entry is malformed',
                             evidence='NFI')
                        entries = None
                        break
                    entries[entry['name']] = entry['sha256']
                if entries is not None:
                    missing = [n for n in SOURCE_BINDING_SECTIONS if n not in entries]
                    if missing:
                        fail('A2_INPUT_BINDING_INVALID',
                             f'decisive inputs not pinned: {missing}', evidence='NFI')
                    elif sha(manifest) != ib.get('sha256'):
                        fail('A2_INPUT_BINDING_INVALID', 'pinned input manifest digest drift')
                    else:
                        binding_info = {'declared_sha256': ib['sha256'],
                                        'recomputed_sha256': sha(manifest), 'match': True}
                        for name in SOURCE_BINDING_SECTIONS:
                            if sha(case.get(name)) != entries[name]:
                                binding_info['match'] = False
                                fail('A2_INPUT_BINDING_INVALID',
                                     f'decisive input {name} drifts from its pinned digest')
            if binding_info is not None:
                binding_info['sections'] = len(SOURCE_BINDING_SECTIONS)

    historical_closed = not historical

    stored_info = None
    stored = case.get('stored_historical')
    if stored is not None:
        if (not isinstance(stored, dict) or not isinstance(stored.get('closed'), bool)
                or not isinstance(stored.get('cutoff'), str)):
            fail('HISTORICAL_SNAPSHOT_INVALID', 'stored historical result is malformed',
                 where='audit', evidence='NFI')
        else:
            try:
                stored_cutoff = when(stored['cutoff'])
            except ValueError:
                stored_cutoff = None
            if stored_cutoff != cutoff:
                fail('A2_HISTORICAL_RECOMPUTE_MISMATCH',
                     'stored historical cutoff differs from the case cutoff',
                     where='audit', evidence='NFI')
                stored_info = {'stored_closed': stored['closed'],
                               'recomputed_closed': historical_closed, 'match': None}
            else:
                match = stored['closed'] == historical_closed
                stored_info = {'stored_closed': stored['closed'],
                               'recomputed_closed': historical_closed, 'match': match}
                if not match:
                    fail('A2_HISTORICAL_RECOMPUTE_MISMATCH',
                         f"stored historical closed={stored['closed']} but recomputation "
                         f"is {historical_closed}", where='audit', evidence='OPEN')

    if scope.get('finding_observation_complete') is not True:
        fail('A2_FINDING_SCOPE_NOT_ATTESTED','unable to show absence of triggering Findings',where='audit',evidence='NFI')
    observed_findings = []

    # ---- registries (v2) ------------------------------------------------
    regs = {}
    if v2:
        regs['episodes'] = _index(case.get('episodes') or [], 'episode_id', 'episodes', fail) or {}
        regs['requirements'] = _index(case.get('requirements') or [], 'requirement_id',
                                      'requirements', fail) or {}
        regs['changes'] = _index(case.get('changes') or [], 'change_id', 'changes', fail) or {}
        regs['builds'] = _index(case.get('builds') or [], 'build_id', 'builds', fail) or {}
        regs['test_runs'] = _index(case.get('test_runs') or [], 'test_run_id', 'test_runs', fail) or {}
        regs['artifacts'] = _index(case.get('artifacts') or [], 'artifact_id', 'artifacts', fail) or {}
        regs['release_decisions'] = _index(case.get('release_decisions') or [], 'decision_id',
                                           'release_decisions', fail) or {}
        regs['selected_paths'] = _index(case.get('selected_paths') or [], 'path_id',
                                        'selected_paths', fail) or {}
        attrs = case.get('attributions') or []
        regs['attributions'] = {}
        if not isinstance(attrs, list):
            fail('A2_REGISTRY_INCONSISTENT', 'attributions is not an array', where='audit', evidence='NFI')
        else:
            for a in attrs:
                if not isinstance(a, dict) or not isinstance(a.get('finding_id'), str):
                    fail('A2_REGISTRY_INCONSISTENT', 'attribution entry lacks finding_id',
                         where='audit', evidence='NFI')
                    continue
                if a['finding_id'] in regs['attributions']:
                    fail('A2_REGISTRY_INCONSISTENT',
                         f"duplicate attribution for {a['finding_id']}", where='audit', evidence='NFI')
                    continue
                regs['attributions'][a['finding_id']] = a

    def attribution_excluded(f):
        """Return ('excluded'|'none', evidence_info)."""
        src = f.get('source_release_id')
        fid = f.get('finding_id', '?')
        if src is None:
            return 'none', ('NFI', 'A2_UNRESOLVED_SOURCE_ATTRIBUTION',
                            'finding has no source release attribution')
        if src == case.get('release_id'):
            return 'none', None
        if not v2:
            return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                            f'finding claims unrelated source {src!r} without attribution evidence')
        record = regs['attributions'].get(fid)
        if record is None:
            return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                            f'finding claims unrelated source {src!r} without attribution evidence')
        if record.get('source_release_id') != src:
            return 'none', ('OPEN', 'A2_UNRELATED_ATTRIBUTION_INVALID',
                            'attribution evidence contradicts the claimed source')
        basis = record.get('basis')
        if (not isinstance(basis, str) or not basis or basis == 'SELF_DECLARED'
                or not isinstance(record.get('evidence_ref'), str) or not record['evidence_ref']
                or not digest_ok(record.get('evidence_sha256'))):
            return 'none', ('OPEN', 'A2_UNRELATED_ATTRIBUTION_INVALID',
                            'attribution evidence is not independent or is malformed')
        try:
            if when(record.get('recorded_at')) > audit:
                return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                                'attribution evidence was recorded after the audit time')
        except ValueError:
            return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                            'attribution record time is missing or unparseable')
        return 'excluded', {'finding_id': fid, 'source_release_id': src,
                            'basis': basis, 'evidence_ref': record['evidence_ref']}

    def target_episode_checks(f):
        """Episode identity, successor relation and target gate closure."""
        target = f.get('target')
        target = target if isinstance(target, dict) else {}
        fid = f.get('finding_id', '?')
        episode_id = target.get('episode_id')
        if not episode_id:
            return None, ('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                          'target carries only the legacy summary shape (no episode_id)')
        if case.get('release_id') not in regs['episodes']:
            return None, ('NFI', 'A2_REGISTRY_INCONSISTENT',
                          'source episode is missing from the episode registry')
        source_ep = regs['episodes'][case['release_id']]
        target_ep = regs['episodes'].get(episode_id)
        if target_ep is None:
            return None, ('NFI', 'A2_TARGET_EPISODE_NOT_FOUND',
                          f'target episode {episode_id!r} is not in the registry')
        state, reason = _successor_status(target_ep, source_ep, regs['episodes'])
        if state == 'SAME':
            return None, ('OPEN', 'A2_TARGET_SAME_AS_SOURCE', reason)
        if target_ep.get('service_id') != scope.get('service_id'):
            return None, ('NFI', 'A2_TARGET_IDENTITY_UNKNOWN',
                          'target episode service does not match the scope')
        if state == 'UNSUPPORTED':
            return None, ('NFI', 'A2_TARGET_RELATION_UNSUPPORTED', reason)
        if state == 'NOT_LEGAL':
            return None, ('OPEN', 'A2_TARGET_NOT_LEGAL_SUCCESSOR', reason)
        try:
            if when(target_ep['released_at']) <= when(source_ep['cutoff']):
                return None, ('OPEN', 'A2_TARGET_NOT_LEGAL_SUCCESSOR',
                              'target was not released after the source cutoff')
        except (KeyError, ValueError):
            return None, ('NFI', 'A2_TARGET_TIME_INCOMPLETE',
                          'target or source episode release time is missing')
        tgt_gates = target_ep.get('gates') or []
        if not isinstance(tgt_gates, list) or not tgt_gates:
            return None, ('NFI', 'A2_TARGET_GATES_MISSING',
                          'target episode has no required gate evidence')
        try:
            tgt_cutoff = when(target_ep.get('cutoff'))
        except ValueError:
            return None, ('NFI', 'A2_TARGET_TIME_INCOMPLETE', 'target cutoff is missing or unparseable')
        for g in tgt_gates:
            if not isinstance(g, dict) or g.get('required') is False:
                continue
            try:
                if when(g.get('evaluated_at')) > tgt_cutoff:
                    return None, ('OPEN', 'GATE_POST_CUTOFF',
                                  f"target gate {g.get('gate_id')} evaluated after the target cutoff")
            except ValueError:
                return None, ('NFI', 'A2_TARGET_TIME_INCOMPLETE',
                              f"target gate {g.get('gate_id')} has no valid evaluation time")
            status = g.get('status')
            if status == 'PASS':
                continue
            if status == 'WAIVED':
                waiver = g.get('waiver') or {}
                try:
                    timing_ok = when(waiver['approved_at']) <= tgt_cutoff
                except (ValueError, KeyError):
                    timing_ok = False
                if not (g.get('gate_id') in policy.get('waivable_gates', [])
                        and waiver.get('approved_by') in policy.get('waiver_approvers', [])
                        and timing_ok):
                    return None, ('OPEN', 'GATE_WAIVER_INVALID',
                                  f"target waiver for {g.get('gate_id')} is invalid")
                continue
            return None, ('OPEN', 'A2_TARGET_VALIDATION_FAILED',
                          f"target required gate {g.get('gate_id')}={status}")
        return (target_ep, (source_ep,)), None

    def target_evidence_checks(f, target_ep):
        """Selected path, digests, coverage and declared comparison."""
        problems = []
        target = f.get('target')
        target = target if isinstance(target, dict) else {}
        fid = f.get('finding_id', '?')
        path_id = target.get('path_id')
        if not path_id:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING', 'target has no selected path id')]
        path = regs['selected_paths'].get(path_id)
        if path is None:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING',
                            f'selected path {path_id!r} is not in the registry')]

        req = regs['requirements'].get(f.get('requirement_link', {}).get('requirement_id'))
        if req is None:
            return False, [('NFI', 'A2_REQUIREMENT_NOT_FOUND',
                            'exact requirement entity is not in the registry')]
        changes = []
        if not isinstance(path.get('change_ids'), list) or not path['change_ids']:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING', 'selected path has no change ids')]
        for cid in path['change_ids']:
            change = regs['changes'].get(cid)
            if change is None:
                return False, [('NFI', 'A2_SELECTED_PATH_MISSING', f'change {cid!r} is missing')]
            changes.append(change)
        build = regs['builds'].get(path.get('build_id'))
        test = regs['test_runs'].get(path.get('test_run_id'))
        art = regs['artifacts'].get(path.get('artifact_id'))
        decision = regs['release_decisions'].get(path.get('decision_id'))
        missing = [name for name, row in (('build', build), ('test_run', test),
                                          ('artifact', art), ('release_decision', decision))
                   if row is None]
        if missing:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING',
                            f'selected path entities are missing: {missing}')]
        if not set(PATH_EDGES) <= set(path.get('edges') or []):
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING',
                            'selected path does not name every typed edge')]

        path_ok = True
        def bad_open(code, reason):
            nonlocal path_ok
            path_ok = False
            problems.append(('OPEN', code, reason))

        if (path.get('requirement_id') != req.get('requirement_id')
                or path.get('requirement_revision') != req.get('revision')):
            bad_open('A2_SELECTED_PATH_MISMATCH',
                     'selected path does not bind the accepted requirement revision')
        for change in changes:
            if (change.get('requirement_id') != req.get('requirement_id')
                    or change.get('requirement_revision') != req.get('revision')):
                bad_open('A2_REQUIREMENT_REVISION_MISMATCH',
                         f"change {change.get('change_id')} uses a different requirement revision")
        if set(build.get('change_ids') or []) != set(path['change_ids']):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'build does not contain the selected changes')
        if test.get('build_id') != build.get('build_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'test run was not executed on the selected build')
        if art.get('build_id') != build.get('build_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'artifact does not belong to the selected build')
        if decision.get('episode_id') != target_ep.get('episode_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'release decision does not approve the target episode')
        if set(decision.get('change_ids') or []) != set(path['change_ids']):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'release decision does not include the selected changes')
        if decision.get('artifact_id') != art.get('artifact_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'release decision does not approve the selected artifact')

        cov = target_ep.get('coverage')
        unit_ok, coverage_ok, cov_problems = coverage_facts(cov)
        problems.extend(cov_problems)
        if any(p[0] == 'NFI' for p in cov_problems):
            # missing coverage is decisive: no declaration comparison is possible
            return False, problems
        if isinstance(test, dict) and isinstance(cov, dict):
            if (test.get('exit_code') != cov.get('exit_code')
                    or test.get('tests_run') != cov.get('tests_run')
                    or test.get('stdout_sha256') != cov.get('stdout_sha256')):
                bad_open('A2_SELECTED_PATH_MISMATCH',
                         'typed test run differs from the archived episode coverage')

        manifest = target_ep.get('manifest')
        snapshot = target_ep.get('snapshot')
        manifest_ok = True
        if not isinstance(manifest, dict) or not isinstance(manifest.get('payload'), dict) \
                or not isinstance(snapshot, dict) or not isinstance(snapshot.get('payload'), dict):
            problems.append(('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                             'target build manifest or snapshot record is missing'))
            return False, problems
        if manifest.get('sha256') != sha(manifest['payload']) \
                or snapshot.get('sha256') != sha(snapshot['payload']):
            manifest_ok = False
            problems.append(('OPEN', 'A2_TARGET_MANIFEST_INVALID',
                             'target manifest or snapshot self-digest is invalid'))
        if build.get('manifest_sha256') != manifest.get('sha256'):
            manifest_ok = False
            problems.append(('OPEN', 'A2_TARGET_MANIFEST_INVALID',
                             'selected build does not bind the target build manifest'))
        man_art = manifest['payload'].get('sha256')
        snap_art = snapshot['payload'].get('artifact_sha256')
        if not digest_ok(art.get('sha256')) or art.get('sha256') != man_art \
                or art.get('sha256') != snap_art:
            manifest_ok = False
            problems.append(('OPEN', 'A2_TARGET_MANIFEST_INVALID',
                             'artifact, build manifest and snapshot digests disagree'))

        try:
            accepted = when(req.get('accepted_at'))
            merged = [when(c.get('merged_at')) for c in changes]
            built = when(build.get('built_at'))
            started = when(test.get('started_at'))
            finished = when(test.get('finished_at'))
            approved = when(decision.get('approved_at'))
            released = when(target_ep.get('released_at'))
            ordered = (all(accepted <= m for m in merged) and min(merged) <= built
                       and built <= started <= finished and finished <= approved
                       and approved <= released)
        except (KeyError, ValueError):
            ordered = False
        if not ordered:
            bad_open('A2_SELECTED_PATH_TEMPORAL_ORDER',
                     'selected path time order violates the frozen inequalities')

        declared = target.get('declared')
        declared_ok = isinstance(declared, dict) and all(
            isinstance(declared.get(k), bool) for k in TARGET_BOOLEANS)
        recomputed = {
            'manifest_complete': manifest_ok,
            'coverage_complete': coverage_ok,
            'selected_path_valid': path_ok,
            'closed': manifest_ok and coverage_ok and path_ok and unit_ok,
            'test_passed': unit_ok,
        }
        if not declared_ok:
            problems.append(('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                             'declared target summary block is missing or malformed'))
        else:
            mismatched = [k for k in TARGET_BOOLEANS if declared[k] != recomputed[k]]
            if mismatched:
                problems.append(('OPEN', 'A2_TARGET_DECLARATION_MISMATCH',
                                 f'declared booleans differ from recomputation: {mismatched}'))
        if problems:
            return False, problems
        return True, []

    for f in case.get('findings') or []:
        try:
            if when(f['observed_at']) > audit:
                continue
        except (KeyError,ValueError):
            fail('A2_FINDING_TIME_INVALID',str(f.get('finding_id')),where='audit',evidence='NFI')
            continue
        fid = f.get('finding_id','?')
        decision, info = attribution_excluded(f)
        if decision == 'excluded':
            exclusions.append(info)
            continue
        if info is not None:
            status, code, reason = info
            ob = {'finding_id': fid, 'status': status, 'code': code}
            obligations.append(ob)
            fail(code, reason, where='audit', evidence=status)
            continue
        observed_findings.append(f)
        link = f.get('requirement_link')
        link = link if isinstance(link, dict) else {}
        if not link.get('requirement_id') or link.get('created_by_finding_id') != fid:
            ob = {'finding_id':fid,'status':'NFI','code':'A2_FINDING_REQUIREMENT_INVALID'}
        else:
            if not v2:
                # legacy summary: exact requirement and raw target evidence are absent
                try:
                    if when(link.get('accepted_at')) < when(f['observed_at']):
                        ob = {'finding_id':fid,'status':'OPEN','code':'A2_REQUIREMENT_TEMPORAL_ORDER'}
                    else:
                        target = f.get('target') or {}
                        due_at = when(target['due_at'])
                        if audit < due_at:
                            ob = {'finding_id':fid,'status':'PENDING','code':'A2_TARGET_NOT_DUE'}
                        else:
                            ob = {'finding_id':fid,'status':'NFI','code':'A2_TARGET_EVIDENCE_INSUFFICIENT'}
                except (ValueError,KeyError):
                    ob = {'finding_id':fid,'status':'NFI','code':'A2_TARGET_TIME_INCOMPLETE'}
            else:
                ob = None
                req = regs['requirements'].get(link.get('requirement_id'))
                if req is None:
                    ob = {'finding_id':fid,'status':'NFI','code':'A2_REQUIREMENT_NOT_FOUND'}
                elif req.get('created_by_finding_id') != fid:
                    ob = {'finding_id':fid,'status':'NFI','code':'A2_FINDING_REQUIREMENT_INVALID'}
                elif (req.get('status') != 'ACCEPTED'
                      or req.get('accepted_revision') != req.get('revision')
                      or not req.get('accepted_by')
                      or 'accepted_at' not in req):
                    ob = {'finding_id':fid,'status':'NFI','code':'A2_REQUIREMENT_NOT_ACCEPTED'}
                elif (link.get('requirement_revision') is not None
                      and link['requirement_revision'] != req.get('revision')):
                    ob = {'finding_id':fid,'status':'OPEN','code':'A2_REQUIREMENT_REVISION_MISMATCH'}
                else:
                    try:
                        created = when(req.get('created_at'))
                        accepted = when(req.get('accepted_at'))
                        observed = when(f['observed_at'])
                        if not (observed < created <= accepted):
                            ob = {'finding_id':fid,'status':'OPEN','code':'A2_REQUIREMENT_TEMPORAL_ORDER'}
                    except (ValueError, KeyError):
                        ob = {'finding_id':fid,'status':'NFI','code':'A2_REQUIREMENT_NOT_ACCEPTED'}
                if ob is None:
                    target = f.get('target')
                    target = target if isinstance(target, dict) else {}
                    try:
                        due_at = when(target.get('due_at'))
                    except ValueError:
                        ob = {'finding_id':fid,'status':'NFI','code':'A2_TARGET_TIME_INCOMPLETE'}
                    else:
                        if audit < due_at:
                            ob = {'finding_id':fid,'status':'PENDING','code':'A2_TARGET_NOT_DUE'}
                        else:
                            ep_result, ep_problem = target_episode_checks(f)
                            if ep_problem is not None:
                                status, code, reason = ep_problem
                                ob = {'finding_id':fid,'status':status,'code':code}
                            else:
                                target_ep = ep_result[0]
                                _, problems = target_evidence_checks(f, target_ep)
                                if problems:
                                    rank = {'OPEN': 0, 'NFI': 1}
                                    status, code, reason = sorted(
                                        problems, key=lambda x: rank.get(x[0], 2))[0]
                                    ob = {'finding_id':fid,'status':status,'code':code}
                                else:
                                    try:
                                        if when(target.get('verified_at')) > audit:
                                            ob = {'finding_id':fid,'status':'NFI',
                                                  'code':'A2_TARGET_VERIFICATION_NOT_YET_VISIBLE'}
                                        elif when(target['verified_at']) < when(f['observed_at']):
                                            ob = {'finding_id':fid,'status':'OPEN',
                                                  'code':'A2_TARGET_VERIFICATION_PRECEDES_FINDING'}
                                        elif when(target['verified_at']) < when(target_ep['released_at']):
                                            ob = {'finding_id':fid,'status':'OPEN',
                                                  'code':'A2_TARGET_VERIFICATION_PRECEDES_RELEASE'}
                                        elif when(target_ep['released_at']) > audit:
                                            ob = {'finding_id':fid,'status':'NFI',
                                                  'code':'A2_TARGET_VERIFICATION_NOT_YET_VISIBLE'}
                                        else:
                                            ob = {'finding_id':fid,'status':'CLOSED',
                                                  'code':'A2_TARGET_VALIDATED'}
                                    except (KeyError, ValueError):
                                        ob = {'finding_id':fid,'status':'NFI',
                                              'code':'A2_TARGET_TIME_INCOMPLETE'}
        obligations.append(ob)
        if ob['status'] != 'CLOSED':
            fail(ob['code'],fid,where='audit',evidence=ob['status'])

    def aggregate():
        status_candidates = [x['evidence_status'] for x in historical + later]
        if 'OPEN' in status_candidates:
            status = 'OPEN'
        elif 'NFI' in status_candidates:
            status = 'NFI'
        elif 'PENDING' in status_candidates:
            status = 'PENDING'
        elif obligations and all(o['status'] == 'CLOSED' for o in obligations):
            status = 'COMPLETED'
        elif observed_findings:
            status = 'NFI'
        elif scope.get('finding_observation_complete') is True:
            status = 'NOT_APPLICABLE'
        else:
            status = 'NFI'
        return status

    evidence_status = aggregate()
    audit_closed = historical_closed and not later

    declared_aggregate = case.get('declared_aggregate')
    declared_agg_info = None
    if declared_aggregate is not None:
        if not isinstance(declared_aggregate, dict):
            fail('A2_OBLIGATION_AGGREGATION_INVALID', 'declared aggregate block is malformed',
                 where='audit', evidence='NFI')
            evidence_status = aggregate()
            audit_closed = historical_closed and not later
        else:
            real = {'machine_decision': 'CLOSED' if audit_closed else 'OPEN',
                    'evidence_status': evidence_status,
                    'obligation_count': len(obligations)}
            mismatched = [k for k in real if declared_aggregate.get(k) != real[k]]
            declared_agg_info = {'declared': declared_aggregate, 'recomputed': real,
                                 'match': not mismatched}
            if mismatched:
                fail('A2_OBLIGATION_AGGREGATION_INVALID',
                     f'declared aggregate differs from recomputation: {mismatched}',
                     where='audit', evidence='NFI')
                evidence_status = aggregate()
                audit_closed = historical_closed and not later

    result = {
        'implementation': VERSION,
        'parent_implementation': PARENT_VERSION,
        'parent_sha256': PARENT_SHA256,
        'schema_version': schema,
        'scope': 'NEW_EXECUTABLE_SUBSET_NOT_FROZEN_107_16',
        'collector_scope_provenance': att.get('source_type','UNKNOWN'),
        'release_id':case.get('release_id'),
        'source_cutoff':case['source_cutoff'],
        'audit_time':case['audit_time'],
        'historical_closed_as_of':historical_closed,
        'audit_closed_as_of':audit_closed,
        'machine_decision':'CLOSED' if audit_closed else 'OPEN',
        'evidence_status':evidence_status,
        'historical_failures':historical,
        'audit_failures':later,
        'failure_codes':[x['code'] for x in historical + later],
        'obligations':obligations,
        'input_sha256':sha(case),
    }
    if stored_info is not None:
        result['historical_recompute'] = stored_info
    if binding_info is not None:
        result['input_binding'] = binding_info
    if declared_agg_info is not None:
        result['declared_aggregate'] = declared_agg_info
    if exclusions:
        result['attribution_exclusions'] = exclusions
    return result

def cli():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--allow-open',action='store_true',help='do not signal process failure for OPEN decisions')
    args=p.parse_args()
    try:
        data=json.loads(args.input.read_text(encoding='utf-8'))
        result=verify(data)
        code=0 if result['machine_decision']=='CLOSED' or args.allow_open else 2
    except UnsupportedSchema as exc:
        result={'implementation':VERSION,'machine_decision':'OPEN','evidence_status':'NFI',
                'failure_codes':['A2_UNSUPPORTED_SCHEMA'],'error':str(exc),
                'input_file':str(args.input)}
        code=3
    except (OSError,ValueError,KeyError,TypeError) as exc:
        result={'implementation':VERSION,'machine_decision':'OPEN','evidence_status':'NFI',
                'failure_codes':['INPUT_INVALID'],'error':str(exc),'input_file':str(args.input)}
        code=3
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f"{result['machine_decision']} {result['failure_codes']}")
    return code

if __name__=='__main__':
    sys.exit(cli())
