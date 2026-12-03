"""A2 mutation run: bypass each decisive verifier guard and prove the suite kills it.

Numbering is the A2 M1xx series; the frozen M47-M62 table is unchanged. Each
mutant is one exact textual replacement applied to a throwaway copy of the
repository; the tests/ suite (T01-T16 included) must fail, and the named killer
test must be among the observed failures. A surviving mutant or an unmatched
killer fails the run.
"""
import argparse
import datetime as dt
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# runs/zh_retro is a committed archive the suite reproduces; only transient
# run outputs are excluded from the throwaway copy.
COPY_EXCLUDE = {'.git', 'frozen_reference', 'dist', 'evidence', '__pycache__'}
COPY_IGNORE = {'a2_mutation', 'original_smoke', 'local_e2_design_smoke.json',
               'frozen_reference_full', 'frozen_reference_recheck'}

MUTANTS = [
    {'id': 'M101', 'guard': 'pinned-input digest comparison is skipped',
     'old': "if sha(case.get(name)) != entries[name]:",
     'new': "if False and sha(case.get(name)) != entries[name]:",
     'killer': 'test_post_seal_gate_change_is_detected'},
    {'id': 'M102', 'guard': 'requirement creator binding is not checked',
     'old': "elif req.get('created_by_finding_id') != fid:",
     'new': "elif False:",
     'killer': 'test_wrong_creator_is_invalid'},
    {'id': 'M103', 'guard': 'link revision mismatch is accepted',
     'old': "elif (link.get('requirement_revision') is not None",
     'new': "elif (False and link.get('requirement_revision') is not None",
     'killer': 'test_link_stale_revision'},
    {'id': 'M104', 'guard': 'target-equals-source detection is skipped',
     'old': "if state == 'SAME':",
     'new': "if False and state == 'SAME':",
     'killer': 'test_c02_target_equals_source'},
    {'id': 'M105', 'guard': 'parallel/branch relations are accepted as legal',
     'old': "return 'UNSUPPORTED', 'parallel releases or branch merges are not defined in this profile'",
     'new': "return 'OK', 'parallel releases or branch merges are not defined in this profile'",
     'killer': 'test_unsupported_relation'},
    {'id': 'M106', 'guard': 'verification-before-finding order is not checked',
     'old': "elif when(target['verified_at']) < when(f['observed_at']):",
     'new': "elif False:",
     'killer': 'test_verification_precedes_finding'},
    {'id': 'M107', 'guard': 'skipped tests are tolerated in coverage',
     'old': "if skips > 0:",
     'new': "if False:",
     'killer': 'test_skipped_tests_break_coverage'},
    {'id': 'M108', 'guard': 'archived unit stdout is not validated',
     'old': "stdout_ok = (isinstance(cov.get('stdout_path'), str) and cov['stdout_path']",
     'new': "stdout_ok = True or (isinstance(cov.get('stdout_path'), str) and cov['stdout_path']",
     'killer': 'test_stdout_digest_must_be_valid'},
    {'id': 'M109', 'guard': 'executed test id count is not compared to tests_run',
     'old': "if not ids_ok or len(test_ids) != tests_run:",
     'new': "if not ids_ok:",
     'killer': 'test_test_id_list_must_match_tests_run'},
    {'id': 'M110', 'guard': 'empty findings accepted without observation attestation',
     'old': "if scope.get('finding_observation_complete') is not True:",
     'new': "if False:",
     'killer': 'test_empty_findings_requires_complete_observation'},
    {'id': 'M111', 'guard': 'unattributed finding is silently excluded',
     'old': "if src is None:\n            return 'none', ('NFI', 'A2_UNRESOLVED_SOURCE_ATTRIBUTION',",
     'new': "if src is None:\n            return 'excluded', (None, 'A2_UNRESOLVED_SOURCE_ATTRIBUTION',",
     'killer': 'test_unknown_attribution_is_nfi'},
    {'id': 'M112', 'guard': 'stored historical mismatch is not reported',
     'old': "if not match:",
     'new': "if False:",
     'killer': 'test_stored_false_recompute_true_mismatch'},
    {'id': 'M113', 'guard': 'self-declared attribution basis is accepted',
     'old': "or not basis or basis == 'SELF_DECLARED'",
     'new': "or not basis",
     'killer': 'test_self_declared_exclusion_is_rejected'},
    {'id': 'M114', 'guard': 'duplicate raw signal identities are tolerated',
     'old': "if len(set(ids)) != len(ids) or not all(isinstance(x,str) and x for x in ids):",
     'new': "if not all(isinstance(x,str) and x for x in ids):",
     'killer': 'test_duplicate_raw_signal_identity'},
    {'id': 'M115', 'guard': 'PENDING due-date guard is skipped',
     'old': "                        if audit < due_at:\n"
            "                            ob = {'finding_id':fid,'status':'PENDING','code':'A2_TARGET_NOT_DUE'}\n"
            "                        else:\n"
            "                            ep_result, ep_problem = target_episode_checks(f)",
     'new': "                        if False:\n"
            "                            ob = {'finding_id':fid,'status':'PENDING','code':'A2_TARGET_NOT_DUE'}\n"
            "                        else:\n"
            "                            ep_result, ep_problem = target_episode_checks(f)",
     'killer': 'test_not_yet_due_is_pending'},
    {'id': 'M116', 'guard': 'target gate evaluated after cutoff is accepted',
     'old': "if when(g.get('evaluated_at')) > tgt_cutoff:",
     'new': "if False and when(g.get('evaluated_at')) > tgt_cutoff:",
     'killer': 'test_target_gate_after_target_cutoff'},
    {'id': 'M117', 'guard': 'declared-vs-recomputed mismatch only in one direction',
     'old': "mismatched = [k for k in TARGET_BOOLEANS if declared[k] != recomputed[k]]",
     'new': "mismatched = [k for k in TARGET_BOOLEANS if declared[k] and not recomputed[k]]",
     'killer': 'test_declared_false_against_green_evidence_is_mismatch'},
    {'id': 'M118', 'guard': 'change requirement revision is not compared',
     'old': "            if (change.get('requirement_id') != req.get('requirement_id')\n"
            "                    or change.get('requirement_revision') != req.get('revision')):",
     'new': "            if (False and (change.get('requirement_id') != req.get('requirement_id')\n"
            "                    or change.get('requirement_revision') != req.get('revision'))):",
     'killer': 'test_revision_mismatch'},
]

FAIL_LINE = re.compile(r'^(?:FAIL|ERROR): (\w+)', re.MULTILINE)
MUTANT_TIMEOUT_SECONDS = 300


def _tree_digest(root: Path) -> str:
    lines = []
    for p in sorted(x for x in root.rglob('*') if x.is_file() and '__pycache__' not in x.parts):
        lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}")
    return hashlib.sha256(('\n'.join(lines) + '\n').encode('utf-8')).hexdigest()


def _copy_repo(dst: Path):
    def ignore(dir_path, names):
        rel = Path(dir_path)
        skip = {n for n in names if n in COPY_EXCLUDE}
        if rel == ROOT / 'runs':
            skip |= {n for n in names if n in COPY_IGNORE}
        return list(skip)
    shutil.copytree(ROOT, dst, ignore=ignore)


def _run_suite(tree: Path, timeout: int):
    try:
        p = subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v'],
                           cwd=tree, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode('utf-8', 'replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
        err = exc.stderr.decode('utf-8', 'replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
        return 124, out, err, True


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', default='runs/a2_mutation')
    args = ap.parse_args()
    out = (ROOT / args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    verifier = ROOT / 'verifier/closure_audit.py'
    src = verifier.read_text(encoding='utf-8')

    invalid = []
    for m in MUTANTS:
        count = src.count(m['old'])
        if count != 1:
            invalid.append({'id': m['id'], 'occurrences': count})
    if invalid:
        raise SystemExit(f"invalid mutants (guard snippet not unique): {invalid}")

    tmp = Path(tempfile.mkdtemp(prefix='a2-mutation-'))
    control = tmp / 'control'
    _copy_repo(control)
    control_start = time.monotonic()
    rc, stdout, stderr, timed_out = _run_suite(control, MUTANT_TIMEOUT_SECONDS)
    control_elapsed = round(time.monotonic() - control_start, 3)
    (out / 'control.stdout.log').write_text(stdout, encoding='utf-8')
    (out / 'control.stderr.log').write_text(stderr, encoding='utf-8')
    if rc != 0 or timed_out:
        raise SystemExit('control run is not green; refusing to score mutants')

    rows = []
    for m in MUTANTS:
        tree = tmp / m['id']
        _copy_repo(tree)
        mutant_src = src.replace(m['old'], m['new'])
        (tree / 'verifier/closure_audit.py').write_text(mutant_src, encoding='utf-8')
        started_utc = dt.datetime.now(dt.timezone.utc).isoformat()
        start = time.monotonic()
        rc, stdout, stderr, timed_out = _run_suite(tree, MUTANT_TIMEOUT_SECONDS)
        elapsed = round(time.monotonic() - start, 3)
        (out / f"{m['id']}.stdout.log").write_text(stdout, encoding='utf-8')
        (out / f"{m['id']}.stderr.log").write_text(stderr, encoding='utf-8')
        killers = sorted(set(FAIL_LINE.findall(stderr)))
        if timed_out:
            kill_type = 'timeout'
        elif rc == 0:
            kill_type = 'survivor'
        elif m['killer'] in killers:
            kill_type = 'assertion'
        else:
            kill_type = 'crash'
        rows.append({'id': m['id'], 'guard': m['guard'],
                     'kill_type': kill_type,
                     'killed': rc != 0,
                     'killer_expected': m['killer'],
                     'killer_observed': m['killer'] in killers,
                     'mutant_source_sha256': hashlib.sha256(mutant_src.encode('utf-8')).hexdigest(),
                     'started_utc': started_utc,
                     'elapsed_seconds': elapsed,
                     'failing_tests': killers})
        shutil.rmtree(tree, ignore_errors=True)

    shutil.rmtree(tmp, ignore_errors=True)
    summary = {'assertion_killed': sum(r['kill_type'] == 'assertion' for r in rows),
               'crash_killed': sum(r['kill_type'] == 'crash' for r in rows),
               'timeout': sum(r['kill_type'] == 'timeout' for r in rows),
               'survivors': sum(r['kill_type'] == 'survivor' for r in rows),
               'invalid': 0}
    report = {
        'mutant_series': 'A2 M1xx',
        'implementation_sha256': hashlib.sha256(src.encode('utf-8')).hexdigest(),
        'binding': {'tests_digest': _tree_digest(ROOT / 'tests'),
                    'scenarios_digest': _tree_digest(ROOT / 'scenarios'),
                    'protocols_digest': _tree_digest(ROOT / 'protocols'),
                    'frozen_manifest_sha256':
                        hashlib.sha256((ROOT / 'frozen_reference/EvidenceClosure/'
                                       'S9_package_manifest.csv').read_bytes()).hexdigest()},
        'python': platform.python_version(),
        'control_green': True,
        'control_elapsed_seconds': control_elapsed,
        'timeout_seconds': MUTANT_TIMEOUT_SECONDS,
        'mutants': rows,
        'summary': summary,
        'passed': all(r['kill_type'] == 'assertion' for r in rows),
    }
    (out / 'result.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n',
                                     encoding='utf-8')
    for r in rows:
        print(f"{r['id']} killed={r['killed']} killer={r['killer_observed']} {r['guard']}")
    print('passed:', report['passed'])
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
