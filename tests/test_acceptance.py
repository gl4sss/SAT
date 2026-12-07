"""T5-04 수용 기준의 점검표 (요구 명세서 9장).

수용 기준 AC-01 ~ AC-43을 그것을 확인하는 자동 시험에 잇는다. AC-01 ~ AC-24의 글은
`docs/aaa/AAA-요구명세서-v1.6.md`의 9장에, AC-25 ~ AC-43의 글은 `docs/요구명세서.md`의
9장에 있다. 자동 시험만으로 다 확인되지 않는 기준은 무엇이 남았는지를 함께 적는다. 맞는
자동 시험이 없는 기준은 시험 목록을 비워 두고, 확인되지 않은 것을 "남은 것"에 적는다.

자동 시험은 모두 가짜 워커로 돈다. "자동 시험 밖에서 확인한 것"에는 SAT에서 실제로 한 것만
적는다. 확인하지 않은 것을 확인했다고 적지 않는다.
"""

from __future__ import annotations

import importlib
from pathlib import Path

AUTO = "자동 시험"
CRITERIA = [f"AC-{n:02d}" for n in range(1, 44)]

# 여러 기준의 "남은 것"에 되풀이해 적는 사실.
NO_REAL_WORKER = "실제 Codex 워커로는 한 번도 돌리지 않았다 (T2-06, T3-06 미실행)"
REPORT_NOT_PORTED = "보고서 단계(4단계)는 네이티브용으로 다시 쓰지 않았다"

# 수용 기준 → (자동 시험, 자동 시험 밖에서 확인한 것, 남은 것)
ACCEPTANCE: dict[str, tuple[list[str], str, str]] = {
    # 미완료 검토 단위가 하나라도 있으면 S3을 시작할 수 없다.
    "AC-01": (
        [
            "test_stages::test_one_unfinished_unit_keeps_g2_closed",
            "test_escalate::test_stage_must_be_reached_first",
        ],
        "",
        "",
    ),
    # 분모의 모든 검토 단위에 대해 검토 세션, 판정, 한 줄 요약이 조회된다.
    "AC-02": (
        [
            "test_review::test_review_runs_from_the_pilot_to_the_next_stage",
            "test_review::test_doubts_and_candidate_verdict_are_kept_on_the_review_record",
        ],
        "",
        "검토 기록의 세션 ID는 레코드 형식이 요구할 뿐이고, 그 값을 직접 견주는 시험은 없다",
    ),
    # 등록된 모든 발견의 스니펫이 적힌 경로와 줄 범위의 원문과 일치한다.
    "AC-03": (
        [
            "test_review::test_snippet_that_differs_from_the_source_fails",
            "test_review::test_evidence_is_read_from_the_source_not_from_the_answer",
            "test_escalate::test_new_findings_pass_the_same_citation_check_as_the_review",
        ],
        "",
        "",
    ),
    # 문맥이 없는 새 LLM 세션이 증적 묶음만으로 발견의 위치와 근거를 설명할 수 있다.
    "AC-04": (
        [
            "test_report::test_fresh_session_can_explain_a_finding_from_the_bundle_alone",
            "test_report::test_answer_that_differs_from_the_record_fails",
        ],
        "",
        "가짜 워커의 답을 기록과 견주는 절차만 확인한다. 새 LLM 세션에 실제로 물어본 적이 없다. "
        f"{NO_REAL_WORKER}. {REPORT_NOT_PORTED}",
    ),
    # 도구가 연결되지 않으면 사용자 요청이 생기고, 응답 전에는 대체하거나 면제하지 않는다.
    "AC-05": (
        [
            "test_tools::test_unavailable_tool_becomes_a_request_and_nothing_else_changes",
            "test_extract_native::test_missing_ida_becomes_a_tool_request_after_confirmation",
            "test_requests::test_exemption_happens_only_through_a_user_response",
        ],
        "",
        "",
    ),
    # S3 도중에 새 코드가 들어오면 S2로 돌아가고 기존 체인이 `재평가 필요`가 된다.
    "AC-06": (
        [
            "test_stages::test_new_code_during_s3_goes_back_to_s2_and_flags_chains",
            "test_escalate::test_new_code_brings_the_stage_back_and_new_findings_are_bundled",
        ],
        "",
        "",
    ),
    # 모든 단계에서 대시보드 상단에 커버리지, 부실 코드 수, 취약점 발생 가능성이 보인다.
    "AC-07": (
        [
            "test_dashboard::test_three_metrics_are_on_every_project_page",
            "test_dashboard::test_likelihood_is_not_assessed_before_the_chaining_stage",
        ],
        "",
        "",
    ),
    # 중단한 뒤 재개하면 끝난 작업 단위를 다시 하지 않고 수치를 두 번 세지 않는다.
    "AC-08": (
        [
            "test_queue::test_restart_does_not_redo_finished_work",
            "test_queue::test_processing_the_same_unit_twice_applies_it_once",
            "test_review::test_review_can_be_paused_and_resumed",
            "test_escalate::test_interrupted_run_resumes_without_repeating_work",
            "test_ops::test_pause_stops_new_work_and_resume_continues",
        ],
        "",
        "",
    ),
    # 증적 묶음을 다른 경로로 옮긴 뒤에도 AC-04가 성립한다.
    "AC-09": (
        [
            "test_report::test_bundle_still_answers_after_being_moved",
            "test_report::test_exported_bundle_has_no_path_of_this_machine",
        ],
        "",
        "가짜 워커의 답을 기록과 견주는 절차만 확인한다. 옮긴 묶음을 새 LLM 세션에 실제로 "
        f"물어본 적이 없다. {NO_REAL_WORKER}. {REPORT_NOT_PORTED}",
    ),
    # 실행의 처음부터 끝까지 대상에서 나온 주소로 나가는 통신이 없다.
    "AC-10": (
        [
            "test_ops::test_only_the_osv_client_opens_network_connections",
            "test_ops::test_connections_of_the_process_group_are_recorded",
            "test_ops::test_hosts_are_read_from_the_target_without_contacting_them",
            "test_ops::test_contact_with_a_host_of_the_target_is_reported",
        ],
        "",
        "연결 상대를 기록하고 대조하는 절차만 확인한다. 실제 실행의 처음부터 끝까지 기록해 "
        f"대조한 적이 없다. {NO_REAL_WORKER}. 이름 조회까지 확인하려면 사용자가 DNS 질의를 "
        "받아 `sat netcheck --dns-log`로 대조해야 한다",
    ),
    # 등록된 모든 부실 코드에 전제와 능력이 기록되어 있다.
    "AC-11": (
        [
            "test_models::test_sloppy_code_requires_both_sides_of_the_primitive",
            "test_review::test_finding_draft_must_carry_what_its_kind_needs",
        ],
        "",
        "",
    ),
    # 워커가 완료를 보고해도 형식이나 인용의 검증에 실패하면 완료가 아니고 다시 할당된다.
    "AC-12": (
        [
            "test_queue::test_worker_saying_done_is_not_enough",
            "test_review::test_unit_left_out_of_the_answer_fails",
            "test_review::test_rejected_output_is_retried_then_split_then_marked_unreviewable",
        ],
        "",
        "",
    ),
    # 설정 파일의 모델 항목을 바꾸면 코드 변경 없이 바뀐 모델이 쓰인다.
    "AC-13": (
        [
            "test_config::test_changing_the_file_changes_the_model",
            "test_worker::test_model_settings_come_from_the_config",
        ],
        "",
        "",
    ),
    # 중단된 프로젝트를 명령 하나로 재개하면 요약이 나오고 중단된 곳부터 이어진다.
    "AC-14": (
        [
            "test_ops::test_pause_stops_new_work_and_resume_continues",
            "test_ops::test_resume_command_shows_the_summary_first",
        ],
        "",
        "",
    ),
    # 오케스트레이터는 워커를 통하지 않고는 LLM을 호출하지 않는다.
    "AC-15": (["test_architecture::test_orchestrator_side_does_not_reach_the_llm"], "", ""),
    # 표본 재검토가 끝나면 종류별 미탐률이 대시보드와 종합 보고서에 나온다.
    "AC-16": (
        [
            "test_review::test_clean_recheck_reports_miss_rates_by_source_kind",
            "test_dashboard::test_quality_shows_miss_rates_failures_and_usage",
        ],
        "",
        f"종합 보고서의 자료에 미탐률이 실리는 것을 확인하는 시험이 없다. {REPORT_NOT_PORTED}",
    ),
    # 워커가 적은 호출 목록이 원문과 기준 이상 어긋나면 그 청크는 완료가 아니다.
    "AC-17": (
        [
            "test_review::test_call_list_check",
            "test_review::test_wrong_call_list_fails_the_chunk",
        ],
        "",
        "기준값(20%)이 의사코드에 맞는지는 실제 워커의 답으로 재지 않았다 (T2-06 미실행)",
    ),
    # 답안이 있는 대상으로 평가하면 답안 항목별 결과(성립, 기록만, 놓침)가 나온다.
    "AC-18": (
        ["test_ops::test_answers_are_sorted_into_chained_recorded_and_missed"],
        "",
        "지어낸 대상과 답안으로만 확인한다. 답안이 있는 실제 대상으로는 평가하지 않았다 "
        "(T7-02). 대상과 답안은 사용자가 공급한다. `조건부 성립`의 구분은 AC-38에 적는다",
    ),
    # 발견을 오탐으로 표시하면 조합에서 빠지고 그 발견을 쓴 체인이 `재평가 필요`가 된다.
    "AC-19": (
        [
            "test_escalate::test_rejected_finding_leaves_and_only_its_chains_are_reevaluated",
            "test_dashboard::test_false_positive_mark_and_its_undo",
        ],
        "",
        "",
    ),
    # 시험 실행이 끝나면 예상치가 나오고, 사용자가 응답하기 전에는 본 검토를 시작하지 않는다.
    "AC-20": (
        [
            "test_review::test_pilot_runs_first_and_its_results_are_kept",
            "test_review::test_review_runs_from_the_pilot_to_the_next_stage",
            "test_review::test_declined_pilot_does_not_start_the_review",
        ],
        "",
        "",
    ),
    # 검토 프롬프트에 범위만 읽으라는 지시가 있다. 워커는 쓰기, 네트워크, 커넥터를 쓰지
    # 못하고, 웹 검색은 취약점 키우기에서만 색인 방식으로 쓴다.
    "AC-21": (
        [
            "test_review::test_prompt_wraps_the_whole_source_in_markers",
            "test_worker::test_command_follows_the_verified_form",
            "test_worker::test_web_search_is_on_only_when_asked_and_never_reaches_outside",
            "test_escalate::test_chain_is_registered_and_the_gate_opens",
            "test_report::test_reports_are_written_and_the_project_completes",
        ],
        "",
        "워커를 부르는 명령의 꼴만 확인한다. 워커가 실제로 파일을 쓰지 못하고 네트워크에 닿지 "
        f"못하는지는 보지 않았다. {NO_REAL_WORKER}. 코드 검토 워커가 전달받은 범위 밖의 "
        "파일을 읽지 않는 것은 프롬프트 지시에 맡긴다",
    ),
    # 보고서에 적힌 수치, ID, 인용 스니펫이 상태 저장소 및 원문과 일치한다.
    "AC-22": (
        [
            "test_report::test_wrong_numbers_and_unknown_ids_fail",
            "test_report::test_quotes_are_compared_with_the_source",
        ],
        "",
        f"{REPORT_NOT_PORTED}. 주소와 오프셋을 코드의 일부로 보는 수치 대조와 CWE 번호의 "
        f"대조(T4-02)는 없다. 실제 워커가 쓴 보고서로는 대조해 보지 않았다. {NO_REAL_WORKER}",
    ),
    # 실행 중에는 기기가 절전에 들지 않고, 끝나면 절전 방지가 풀린다.
    "AC-23": (
        ["test_ops::test_sleep_is_prevented_while_running_and_released_after"],
        "",
        "절전 방지 명령을 띄우고 거두는 것만 확인한다. 덮개를 닫아서 드는 절전은 막지 못한다",
    ),
    # 같은 네트워크의 다른 기기에서 대시보드 주소로 접속하면 연결되지 않는다.
    "AC-24": (
        [
            "test_dashboard::test_only_the_local_address_is_served",
            "test_dashboard::test_tailnet_access_is_off_unless_asked",
        ],
        "",
        "다른 기기에서 실제로 접속을 시도해 보지 않았다. `sat dashboard --tailscale`로 "
        "켜면 같은 tailnet의 기기에는 열린다 (기본은 꺼져 있다)",
    ),
    # 대상 바이너리의 모든 함수가 네 상태 중 하나를 가지며, 제외된 함수마다 사유가 있다.
    "AC-25": (
        [
            "test_extract_native::test_every_function_becomes_a_unit_and_the_summary_counts_them",
            "test_extract_native::test_unreviewable_function_is_registered_with_its_reason",
            "test_extract_analysis::test_runtime_code_and_thunks_are_excluded_with_their_reason",
            "test_extract_analysis::test_exclusion_list_names_what_was_left_out_and_why",
            "test_extract_nosource::test_address_inside_another_function_is_left_to_that_unit",
            "test_models::test_excluded_unit_needs_a_reason",
        ],
        "",
        "",
    ),
    # 호출자 문맥 없이 실행하면 호출자 가정에 기대는 체인이 모두 `조건부`이고 `성립`의
    # 수에 들지 않는다.
    "AC-26": (
        [
            "test_escalate::test_unresolved_caller_assumption_makes_the_chain_conditional",
            "test_escalate::test_unknown_controller_needs_a_caller_assumption",
            "test_escalate::test_status_rules_apply_from_the_top",
        ],
        "",
        "`성립`의 수에 들지 않는 것은 체인의 상태로만 본다. 조건부 체인을 넣고 대시보드와 "
        f"종합 보고서의 집계를 확인하는 시험은 없다. {REPORT_NOT_PORTED}",
    ),
    # 공격자 통제 인자 명세를 더하면 그 명세로 가정이 풀린 체인만 `조건부`에서 벗어난다.
    "AC-27": (
        [
            "test_escalate::test_matching_entry_resolves_the_assumption_of_that_chain_only",
            "test_escalate::test_control_spec_is_applied_when_a_chain_is_dug",
        ],
        "",
        "",
    ),
    # 신뢰 주체만이 값을 정하는 체인은 `성립`의 수에 들지 않고 취약점 보고서가 쓰이지 않는다.
    "AC-28": (
        [
            "test_escalate::test_trusted_controller_gives_a_trusted_premise_chain",
            "test_escalate::test_status_rules_apply_from_the_top",
        ],
        "",
        "체인의 상태가 `신뢰 주체 전제`가 되는 것만 확인한다. 그 체인의 취약점 보고서가 "
        "쓰이지 않는 것과 집계에서 빠지는 것을 확인하는 시험은 없다. "
        f"{REPORT_NOT_PORTED}",
    ),
    # 모든 발견의 위치에 대상 바이너리의 해시와 함수 주소가 있고, 그 함수의 디스어셈블리가
    # 증적 묶음에 있다.
    "AC-29": (
        [
            "test_review::test_evidence_is_read_from_the_source_not_from_the_answer",
            "test_extract_native::test_decompiled_function_is_a_pseudocode_unit_with_its_disassembly",
            "test_extract_native::test_every_function_becomes_a_unit_and_the_summary_counts_them",
        ],
        "",
        "알려진 취약점의 발견은 버전 표기로만 대조하므로 위치가 비어 있다. 등록된 발견을 "
        "모두 훑어 디스어셈블리가 증적 묶음에 있는지 보는 시험은 없다",
    ),
    # `확정(정적)`이고 메모리 오염을 다루는 체인의 고리마다 디스어셈블리로 확인한 주소가 있다.
    "AC-30": (
        [
            "test_escalate::test_confirmed_memory_chain_needs_a_checked_asm_range",
            "test_escalate::test_asm_range_outside_the_function_is_dropped_alone",
        ],
        "",
        "검증은 대조를 통과한 주소 범위가 고리 하나에라도 있으면 받는다. 메모리 오염을 "
        "다루는 고리마다 주소가 있는지는 확인하지 않는다",
    ),
    # 부실 코드가 등록된 함수는 모두 교차 확인을 거쳤고, `어긋남`인 발견은 기각되어 있다.
    "AC-31": (
        [
            "test_review::test_crosscheck_targets_are_picked_mechanically",
            "test_review::test_crosscheck_result_is_recorded_on_the_finding",
            "test_review::test_gate_stays_closed_until_the_crosscheck_is_finished",
        ],
        "",
        "디스어셈블리가 원문인 단위의 발견은 교차 확인의 대상이 아니다. 교차 확인이 끝내 "
        "실패한 발견은 `가릴 수 없음`으로 남고 단계를 막지 않는다",
    ),
    # 사용량 한도로 실패한 호출이 실패 횟수에 들지 않고, 단계가 멈춘 사유가 이력에 남는다.
    "AC-32": (
        [
            "test_queue::test_a_server_limit_stops_the_stage_without_counting_attempts",
            "test_worker::test_a_usage_limit_is_told_apart_from_other_transient_failures",
            "test_ops::test_a_usage_limit_stops_the_run_and_the_next_run_continues",
        ],
        "",
        f"실제로 한도에 닿은 실행으로는 확인하지 않았다. {NO_REAL_WORKER}",
    ),
    # 같은 상태에서 취약점 키우기를 다시 시작해도 끝난 묶음 작업이 다시 계획되지 않는다.
    "AC-33": (
        [
            "test_escalate::test_interrupted_run_resumes_without_repeating_work",
            "test_escalate_fanout::test_a_new_finding_from_this_stage_does_not_replan_the_bundles",
            "test_escalate_fanout::test_a_rediscovered_finding_does_not_replan_the_bundles",
        ],
        "",
        "",
    ),
    # 보조 필드에 없는 위치가 적힌 응답에서 그 항목만 버려지고 핵심 결과는 반영된다.
    "AC-34": (
        [
            "test_escalate::test_dropped_auxiliary_fields_are_recorded_and_the_chain_is_kept",
            "test_escalate::test_asm_range_outside_the_function_is_dropped_alone",
            "test_escalate_fanout::test_a_wrong_next_location_is_dropped_and_the_result_is_kept",
        ],
        "",
        "",
    ),
    # 공격 표면의 선택을 바꾸어도 코드 검토의 분모와 선별 평가의 통과 기준이 그대로이다.
    "AC-35": (
        [
            "test_attack_surface::test_focus_is_a_priority_not_a_scope_cut",
            "test_attack_surface::test_selection_never_lowers_a_triage_grade",
        ],
        "소스에서 `attack_surfaces`를 쓰는 곳을 찾아, 프롬프트와 체인을 고르는 순서와 "
        "기록에만 쓰이는 것을 보았다",
        "선택이 프롬프트에 우선순위로만 실리는 것을 확인한다. 선택을 바꾼 앞뒤의 분모와 "
        "선별 평가를 통과한 수를 직접 견주는 시험은 없다",
    ),
    # 종합 보고서에 적힌 단계별 설정이 실행 기록의 설정과 일치한다.
    "AC-36": (
        [
            "test_attack_surface::test_report_states_the_selection_each_stage_actually_ran_with",
            "test_escalate_fanout::test_stage_runs_with_and_records_its_reasoning_effort",
        ],
        "",
        "보고서의 자료가 단계별로 실행 기록에서 읽는 것은 공격 표면의 선택뿐이다. 모델과 "
        "추론 강도는 마지막 실행의 것만 적고, 상한값과 신뢰 주체의 설정은 적지 않는다 "
        f"(RPT-13, T4-01). {REPORT_NOT_PORTED}",
    ),
    # 디컴파일러가 네트워크가 막힌 채로 실행되고, 연결한 상대가 모두 허용 목록 안에 있다.
    "AC-37": (
        [
            "test_extract_native::test_tools_are_wrapped_in_a_no_network_sandbox",
            "test_ops::test_only_the_osv_client_opens_network_connections",
            "test_extract_analysis::test_lookup_goes_to_the_osv_server_only",
            "test_ops::test_connections_of_the_process_group_are_recorded",
            "test_ops::test_contact_with_a_host_of_the_target_is_reported",
        ],
        "",
        "감싸는 명령의 꼴과 연결 상대를 기록하고 대조하는 절차만 확인한다. 막힌 상태에서 "
        "디컴파일러의 연결이 실제로 실패하는지는 보지 않았다. `sat netcheck`는 주소로 "
        "기록된 상대를 허용 목록과 견주지 않는다 (허용 목록은 DNS 기록의 이름에만 쓴다). "
        f"실제 실행의 처음부터 끝까지 기록해 대조한 적이 없다. {NO_REAL_WORKER}",
    ),
    # 답안이 있는 라이브러리로 평가하면 항목별 결과(성립, 조건부 성립, 기록만, 놓침)가 나온다.
    "AC-38": (
        [],
        "",
        "평가 결과에 `조건부 성립`의 구분이 없다. 평가 기능을 네이티브용으로 바꾸지 않았다 "
        "(T7-01). 세 가지 결과(성립, 기록만, 놓침)로 나누는 것은 AC-18의 시험이 확인한다. "
        "답안이 있는 라이브러리로는 평가하지 않았다 (T7-02)",
    ),
    # `그 밖` 갈래의 발견은 등록되지 않고 수만 남으며, `flows_to`가 없는 `조력`은 불합격이다.
    "AC-39": (
        [
            "test_review::test_other_tier_findings_are_counted_not_registered",
            "test_review::test_assisting_category_needs_flows_to",
        ],
        "",
        "",
    ),
    # 범위 문서가 없으면 범위 판정 없이 끝까지 돌고, 있으면 체인마다 범위 판정과 문서에
    # 실제로 있는 근거 위치가 기록된다.
    "AC-40": (
        [
            "test_targets::test_project_works_without_policy_documents",
            "test_escalate::test_policy_section_follows_the_policy_documents",
            "test_escalate::test_policy_verdict_must_point_into_the_policy_documents",
            "test_escalate::test_policy_documents_present_from_the_start_are_judged_with_the_chain",
        ],
        "",
        "문서가 없을 때 보고서 단계까지 가는 것은 따로 시험하지 않고, 범위 문서 없이 도는 "
        "다른 시험들에 기댄다",
    ),
    # 범위 문서의 유무와 내용이 코드 검토의 분모와 등록되는 발견을 바꾸지 않는다.
    "AC-41": (
        [],
        "소스에서 범위 문서를 다루는 곳을 찾아, 추출의 복사(`extract/policy.py`)와 취약점 "
        "키우기에만 있고 `src/sat/review`에는 없는 것을 보았다",
        "범위 문서를 둔 실행과 두지 않은 실행의 분모와 등록된 발견을 견주는 시험이 없다. "
        "범위 문서가 바뀌어도 체인의 상태와 등급이 그대로인 것만 다른 시험"
        "(`test_changed_policy_documents_only_rejudge_the_scope`)이 확인한다",
    ),
    # 진입점 후보마다 무리와 경로가 기록되고, 무리가 분류와 분모를 바꾸지 않는다. 묶음의
    # 할당 순서가 갈래와 무리의 순서(ESC-29)를 따른다.
    "AC-42": (
        [
            "test_extract_analysis::test_functions_reading_outside_values_are_direct_input_by_route",
            "test_extract_analysis::test_function_of_several_kinds_lists_all_and_takes_the_earliest_group",
            "test_extract_analysis::test_candidates_never_change_the_review_scope",
            "test_escalate::test_bundles_with_direct_tier_findings_are_allocated_first",
        ],
        "",
        "",
    ),
    # 체인마다 공격 시나리오와 공격자 구분이 기록된다. `그 밖의 공격자`는 따로 세어지고
    # 순서에서 뒤로 가며 기본 설정에서 취약점 보고서가 만들어지지 않는다. 공격자 구분이
    # 코드 검토의 분모와 기록을 바꾸지 않는다.
    "AC-43": (
        [
            "test_escalate::test_chain_is_registered_and_the_gate_opens",
            "test_escalate::test_standing_rules_apply_from_the_top",
            "test_escalate::test_standing_follows_the_assumptions_and_the_reportable_list",
            "test_escalate::test_unresolved_caller_assumption_makes_the_chain_conditional",
            "test_escalate::test_round_order_puts_reportable_attackers_first",
            "test_escalate::test_changing_the_reportable_attackers_rederives_the_standing",
        ],
        "",
        "기록, 구분의 규칙, 라운드의 순서만 확인한다. `그 밖의 공격자`를 대시보드와 종합 "
        "보고서에서 따로 세는 것과, 기본 설정에서 그 체인의 취약점 보고서를 만들지 않는 "
        f"것(T4-03)은 만들지 않았고 시험도 없다. {REPORT_NOT_PORTED}. 공격자 구분이 "
        "바뀌어도 체인의 상태와 등급이 그대로인 것만 보고, 분모와 검토 기록은 직접 견주지 "
        "않는다",
    ),
}


def test_every_acceptance_criterion_is_tied_to_existing_tests():
    assert sorted(ACCEPTANCE) == CRITERIA
    for criterion, (tests, _, left) in ACCEPTANCE.items():
        assert len(set(tests)) == len(tests), criterion
        for reference in tests:
            module, name = reference.split("::")
            assert module.startswith("test_") and name.startswith("test_"), reference
            found = getattr(importlib.import_module(module), name, None)
            assert callable(found), f"{criterion}: {reference}가 없다"
        if not tests:
            # 자동 시험이 없는 기준은 무엇이 확인되지 않았는지를 적어 두어야 한다.
            assert left.strip(), f"{criterion}: 자동 시험이 없는데 남은 것이 비어 있다"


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
        lines.append(f"| {criterion} | {names or '-'} | {also or '-'} | {left or '-'} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    Path(__file__).resolve().parent.parent.joinpath("docs", "수용기준-점검표.md").write_text(
        checklist_markdown(), encoding="utf-8"
    )
