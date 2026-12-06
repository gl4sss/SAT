"""T6-05 수용 기준의 점검표 (요구 명세서 9장).

수용 기준 AC-01 ~ AC-24를 그것을 확인하는 자동 시험에 잇는다. 자동 시험만으로 다 확인되지
않는 기준은 무엇을 어떻게 더 확인했는지, 무엇이 남았는지를 함께 적는다.
"""

from __future__ import annotations

import importlib
from pathlib import Path

AUTO = "자동 시험"
# 수용 기준 → (자동 시험, 자동 시험 밖에서 확인한 것, 남은 것)
ACCEPTANCE: dict[str, tuple[list[str], str, str]] = {
    "AC-01": (
        [
            "test_stages::test_one_unfinished_unit_keeps_g2_closed",
            "test_escalate::test_stage_must_be_reached_first",
        ],
        "",
        "",
    ),
    "AC-02": (["test_review::test_full_review_reaches_full_coverage"], "", ""),
    "AC-03": (
        [
            "test_review::test_snippet_that_differs_from_the_source_fails",
            "test_review::test_findings_are_registered_with_evidence_read_from_the_source",
        ],
        "",
        "",
    ),
    "AC-04": (
        ["test_report::test_fresh_session_can_explain_a_finding_from_the_bundle_alone"],
        "지어낸 앱으로 실제 워커에게 물어 2개 중 2개가 일치했다",
        "실제 앱으로는 하지 않았다",
    ),
    "AC-05": (
        ["test_tools::test_unavailable_tool_becomes_a_request_and_nothing_else_changes"],
        "",
        "",
    ),
    "AC-06": (
        [
            "test_stages::test_new_code_during_s3_goes_back_to_s2_and_flags_chains",
            "test_escalate::test_new_code_brings_the_stage_back_and_new_findings_are_bundled",
        ],
        "",
        "",
    ),
    "AC-07": (
        [
            "test_dashboard::test_three_metrics_are_on_every_project_page",
            "test_dashboard::test_likelihood_is_not_assessed_before_the_chaining_stage",
        ],
        "브라우저로 화면을 열어 보았다",
        "",
    ),
    "AC-08": (
        [
            "test_queue::test_restart_does_not_redo_finished_work",
            "test_escalate::test_interrupted_run_resumes_without_repeating_work",
            "test_ops::test_pause_stops_new_work_and_resume_continues",
        ],
        "",
        "",
    ),
    "AC-09": (
        ["test_report::test_bundle_still_answers_after_being_moved"],
        "지어낸 앱의 묶음을 다른 경로로 복사해 실제 워커에게 물어 2개 중 2개가 일치했다",
        "",
    ),
    "AC-10": (
        [
            "test_ops::test_only_the_osv_client_opens_network_connections",
            "test_ops::test_connections_of_the_process_group_are_recorded",
            "test_ops::test_contact_with_a_host_of_the_target_is_reported",
        ],
        "실제 워커 호출 하나 동안 연결 상대를 기록해 LLM 엔드포인트 하나만 나온 것을 보았다",
        "이름 조회까지 확인하려면 사용자가 DNS 질의를 받아 "
        "`sat netcheck --dns-log`로 대조해야 한다. "
        "실행 전 과정에 대해서는 하지 않았다",
    ),
    "AC-11": (
        [
            "test_models::test_sloppy_code_requires_both_sides_of_the_primitive",
            "test_review::test_findings_are_registered_with_evidence_read_from_the_source",
        ],
        "",
        "",
    ),
    "AC-12": (
        [
            "test_queue::test_worker_saying_done_is_not_enough",
            "test_review::test_unit_left_out_of_the_answer_fails",
            "test_review::test_rejected_output_is_retried_then_split_then_marked_unreviewable",
        ],
        "",
        "",
    ),
    "AC-13": (
        [
            "test_config::test_changing_the_file_changes_the_model",
            "test_worker::test_model_settings_come_from_the_config",
        ],
        "",
        "",
    ),
    "AC-14": (
        [
            "test_ops::test_pause_stops_new_work_and_resume_continues",
            "test_ops::test_resume_command_shows_the_summary_first",
        ],
        "지어낸 프로젝트에 `sat resume`을 실행해 요약이 먼저 나오는 것을 보았다",
        "",
    ),
    "AC-15": (["test_architecture::test_orchestrator_side_does_not_reach_the_llm"], "", ""),
    "AC-16": (
        [
            "test_review::test_clean_recheck_reports_zero_miss_rate_and_opens_the_gate",
            "test_dashboard::test_quality_shows_miss_rates_failures_and_usage",
            "test_report::test_facts_come_from_the_state_store",
        ],
        "",
        "",
    ),
    "AC-17": (["test_review::test_call_list_check"], "", ""),
    "AC-18": (
        ["test_ops::test_answers_are_sorted_into_chained_recorded_and_missed"],
        "",
        "공개된 학습용 앱과 그 정답으로는 아직 평가하지 않았다. 앱과 정답은 사용자가 공급한다",
    ),
    "AC-19": (
        [
            "test_escalate::test_rejected_finding_leaves_and_only_its_chains_are_reevaluated",
            "test_dashboard::test_false_positive_mark_and_its_undo",
        ],
        "",
        "",
    ),
    "AC-20": (["test_review::test_pilot_runs_first_and_its_results_are_kept"], "", ""),
    "AC-21": (
        [
            "test_worker::test_command_follows_the_verified_form",
            "test_worker::test_web_search_is_on_only_when_asked_and_never_reaches_outside",
            "test_escalate::test_chain_is_registered_and_the_gate_opens",
        ],
        "실제 워커 실행 전후로 증적 묶음의 파일이 바뀌지 않은 것을 보았다",
        "코드 검토 워커가 전달받은 범위 밖의 파일을 읽지 않는 것은 "
        "프롬프트 지시에 맡긴다 (명세 v1.1)",
    ),
    "AC-22": (
        [
            "test_report::test_wrong_numbers_and_unknown_ids_fail",
            "test_report::test_quotes_are_compared_with_the_source",
        ],
        "실제 워커가 쓴 보고서가 인용 불일치로 한 번 불합격한 뒤 다시 써서 통과했다",
        "",
    ),
    "AC-23": (
        ["test_ops::test_sleep_is_prevented_while_running_and_released_after"],
        "실행 중에 절전 방지가 걸리고 끝난 뒤 풀리는 것을 `pmset -g assertions`로 보았다",
        "덮개를 닫아서 드는 절전은 막지 못한다",
    ),
    "AC-24": (
        ["test_dashboard::test_only_the_local_address_is_served"],
        "",
        "다른 기기에서 실제로 접속을 시도해 보지는 않았다",
    ),
}


def test_every_acceptance_criterion_is_tied_to_existing_tests():
    assert sorted(ACCEPTANCE) == [f"AC-{n:02d}" for n in range(1, 25)]
    for criterion, (tests, _, _) in ACCEPTANCE.items():
        assert tests, criterion
        for reference in tests:
            module, name = reference.split("::")
            assert callable(getattr(importlib.import_module(module), name)), reference


def checklist_markdown() -> str:
    """수용 기준마다 그것을 확인하는 시험을 적은 점검표."""
    lines = [
        "# 수용 기준 점검표",
        "",
        "요구 명세서 9장의 수용 기준을 확인한 방법이다. `tests/test_acceptance.py`에서 만든다.",
        "",
        "| 기준 | 자동 시험 | 그 밖에 확인한 것 | 남은 것 |",
        "|---|---|---|---|",
    ]
    for criterion, (tests, also, left) in ACCEPTANCE.items():
        names = "<br>".join(f"`{name}`" for name in tests)
        lines.append(f"| {criterion} | {names} | {also or '-'} | {left or '-'} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    Path(__file__).resolve().parent.parent.joinpath("docs", "수용기준-점검표.md").write_text(
        checklist_markdown(), encoding="utf-8"
    )
