from copy import deepcopy
from pathlib import Path
import runpy

from app.rbac_review import ReadScope, review

DEMO = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'evaluation' / 'rbac_review_check.py'))
scenario, by_name, evaluate = (DEMO[key] for key in ('scenario', 'by_name', 'evaluate'))


def test_controlled_outcomes_and_audit_only_comparison():
    result = evaluate()
    rows = by_name(result)
    assert rows['routine-settings']['evidence']['observed_use_ids'] == ['routine-get']
    unused = rows['legacy-settings']
    assert unused['change_confidence'] == 'sufficient_for_review'
    assert unused['risk_of_retaining']['level'] == 'limited'
    diff = unused['proposal']['unified_diff']
    assert '-  - legacy-settings' in diff
    assert '-  - routine-settings' not in diff
    assert unused['proposal']['validation']['other_modeled_grants_preserved'] == 2
    rare = rows['maintenance-settings']
    assert 'scheduled_work_outside_window' in rare['reasons']
    assert rare['evidence']['schedule']['schedule'] == '0 3 * * *'
    assert rare['proposal'] is None
    assert result['controlled_comparison'] == {
        'fixture_grants': 3, 'review_false_removals': 0, 'audit_only_false_removals': 1,
        'holdout_observed_use_ids': ['maintenance-get'],
    }


def test_no_coverage_or_wrong_source_defers_and_inputs_are_unchanged():
    docs, baseline, coverage = scenario()
    original = deepcopy(docs)
    for declaration in (None, coverage.model_copy(update={'source': 'other'})):
        row = by_name(review(docs, baseline, declaration))['legacy-settings']
        assert row['decision'] == 'defer' and row['proposal'] is None
        assert 'named_read_coverage_unconfirmed' in row['reasons']
    review(docs, baseline, coverage)
    assert docs == original


def test_ambiguous_audit_evidence_blocks_removal():
    docs, baseline, coverage = scenario()
    workload = next(row for row in baseline.workloads if row.workload.name == 'routine')
    activity = workload.audit[0]
    ambiguous = activity.model_copy(update={'attribution': activity.attribution.model_copy(
        update={'status': 'uncertain', 'reason': 'unknown_owner'})})
    baseline.unattributed_audit.append(ambiguous)
    row = by_name(review(docs, baseline, coverage))['legacy-settings']
    assert row['decision'] == 'defer'
    assert 'workload_attribution_ambiguous_or_missing' in row['reasons']
    assert row['evidence']['ambiguous_audit_ids'] == ['routine-get']


def test_additional_role_binding_blocks_diff():
    docs, baseline, coverage = scenario()
    binding = next(obj for obj in docs if obj['kind'] == 'RoleBinding' and obj['metadata']['name'] == 'routine-reader')
    shared = deepcopy(binding)
    shared['metadata']['name'] = 'additional-binding'
    shared['subjects'][0]['name'] = 'maintenance'
    rows = review([*docs, shared], baseline, coverage)['recommendations']
    row = next(row for row in rows if row['grant']['resource_names'] == ['legacy-settings']
               and row['grant']['subject'].endswith('/routine'))
    assert row['decision'] == 'defer' and row['proposal'] is None
    assert 'shared_or_overlapping_grant_or_unverified_diff' in row['reasons']


def test_gap_in_capture_blocks_diff_even_with_coverage_declaration():
    docs, baseline, coverage = scenario()
    baseline.audit_coverage['rejected_input_records'] = 1
    row = by_name(review(docs, baseline, coverage))['legacy-settings']
    assert row['decision'] == 'defer'
    assert 'audit_coverage_gaps' in row['reasons']


def test_multi_name_rule_requires_coverage_for_each_name_and_preserves_other_grants():
    docs, baseline, coverage = scenario()
    role = next(doc for doc in docs if doc['kind'] == 'Role' and doc['metadata']['name'] == 'routine-reader')
    role['rules'][1]['resourceNames'].append('another-legacy-setting')

    def candidate(declaration):
        return next(row for row in review(docs, baseline, declaration)['recommendations']
                    if 'legacy-settings' in row['grant']['resource_names'])

    assert candidate(coverage)['decision'] == 'defer'
    scope = next(row for row in coverage.complete_named_reads if row.name == 'legacy-settings').model_dump()
    coverage.complete_named_reads.append(ReadScope(**{**scope, 'name': 'another-legacy-setting'}))
    proposed = candidate(coverage)
    assert proposed['decision'] == 'propose_removal'
    assert proposed['proposal']['proposed_role']['rules'] == [role['rules'][0]]
    assert proposed['proposal']['validation']['other_modeled_grants_preserved'] == 2


def test_review_vs_audit_only_across_declared_windows():
    cases = DEMO['compare_windows']()['cases']
    assert [case['review']['required_wrongly_proposed'] for case in cases] == [0, 0, 0]
    assert [case['audit_only']['required_wrongly_proposed'] for case in cases] == [1, 1, 1]
    assert [case['review']['unnecessary_missed'] for case in cases] == [0, 1, 1]
