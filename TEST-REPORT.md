# Test report: AI-Agent-WebLog-Hunt 1.0.0

Run 15 December 2026 on Linux by Vairav. Synthetic logs only. This report does not cover Windows or macOS.

```
6e53ca882c9c6034f19d0a7515b77dc8f9d840ba53d95fd3096c4c091b7fabca  ai_agent_weblog_hunt.py
cdb3956ef6e471b3959ba641d3afa407569eefaa4f2e5b34e1908be82d7bee80  tests/test_hunt.py
```

## Python 3.9.25
```
test_no_false_positive_on_normal_queries (test_hunt.TestClassify) ... ok
test_payloads (test_hunt.TestClassify) ... ok
test_artex_word_boundary (test_hunt.TestCoverageAndRobustness) ... ok
test_benign_monitor_not_flagged (test_hunt.TestCoverageAndRobustness) ... ok
test_clean_complete_run_reports_coverage (test_hunt.TestCoverageAndRobustness) ... ok
test_complete_run_says_complete (test_hunt.TestCoverageAndRobustness) ... ok
test_corrupt_gzip_is_incomplete_not_clean (test_hunt.TestCoverageAndRobustness) ... ok
test_csv_formula_neutralised (test_hunt.TestCoverageAndRobustness) ... ok
test_exit2_with_incomplete_input_is_flagged (test_hunt.TestCoverageAndRobustness) ... ok
test_findings_take_precedence_over_incomplete (test_hunt.TestCoverageAndRobustness) ... ok
test_ipv6_clients (test_hunt.TestCoverageAndRobustness) ... ok
test_large_file (test_hunt.TestCoverageAndRobustness) ... ok
test_many_unparsed_lines_is_incomplete (test_hunt.TestCoverageAndRobustness) ... ok
test_missing_path_and_skipped_files_reported (test_hunt.TestCoverageAndRobustness) ... ok
test_mixed_timezones_and_out_of_order (test_hunt.TestCoverageAndRobustness) ... ok
test_readable_report_shows_completeness_banner (test_hunt.TestCoverageAndRobustness) ... ok
test_rotated_names_discovered (test_hunt.TestCoverageAndRobustness) ... ok
test_xff_ignored_unless_proxy_trusted (test_hunt.TestCoverageAndRobustness) ... ok
test_blocks_without_success_are_not_bypass (test_hunt.TestDetections) ... ok
test_clean_log_exit_zero (test_hunt.TestDetections) ... ok
test_directory_iis_and_out_dir (test_hunt.TestDetections) ... ok
test_exclude_and_since (test_hunt.TestDetections) ... ok
test_known_artex_ua_is_high (test_hunt.TestDetections) ... ok
test_known_ip (test_hunt.TestDetections) ... ok
test_machine_pace_and_sweep (test_hunt.TestDetections) ... ok
test_no_lines_exit_4 (test_hunt.TestDetections) ... ok
test_numbered_shells_and_secret_probes (test_hunt.TestDetections) ... ok
test_probe_then_allowed_is_high (test_hunt.TestDetections) ... ok
test_query_secrets_redacted (test_hunt.TestDetections) ... ok
test_readable_report_runs (test_hunt.TestDetections) ... ok
test_spoof_and_scanner_review (test_hunt.TestDetections) ... ok
test_combined_line (test_hunt.TestParsing) ... ok
test_gzip (test_hunt.TestParsing) ... ok
test_iis_w3c (test_hunt.TestParsing) ... ok
test_json_lines_and_waf_action (test_hunt.TestParsing) ... ok
test_timestamp_offsets (test_hunt.TestParsing) ... ok
----------------------------------------------------------------------
Ran 36 tests in 3.466s
OK
```

## Python 3.11.18
```
test_no_false_positive_on_normal_queries (test_hunt.TestClassify.test_no_false_positive_on_normal_queries) ... ok
test_payloads (test_hunt.TestClassify.test_payloads) ... ok
test_artex_word_boundary (test_hunt.TestCoverageAndRobustness.test_artex_word_boundary) ... ok
test_benign_monitor_not_flagged (test_hunt.TestCoverageAndRobustness.test_benign_monitor_not_flagged) ... ok
test_clean_complete_run_reports_coverage (test_hunt.TestCoverageAndRobustness.test_clean_complete_run_reports_coverage) ... ok
test_complete_run_says_complete (test_hunt.TestCoverageAndRobustness.test_complete_run_says_complete) ... ok
test_corrupt_gzip_is_incomplete_not_clean (test_hunt.TestCoverageAndRobustness.test_corrupt_gzip_is_incomplete_not_clean) ... ok
test_csv_formula_neutralised (test_hunt.TestCoverageAndRobustness.test_csv_formula_neutralised) ... ok
test_exit2_with_incomplete_input_is_flagged (test_hunt.TestCoverageAndRobustness.test_exit2_with_incomplete_input_is_flagged) ... ok
test_findings_take_precedence_over_incomplete (test_hunt.TestCoverageAndRobustness.test_findings_take_precedence_over_incomplete) ... ok
test_ipv6_clients (test_hunt.TestCoverageAndRobustness.test_ipv6_clients) ... ok
test_large_file (test_hunt.TestCoverageAndRobustness.test_large_file) ... ok
test_many_unparsed_lines_is_incomplete (test_hunt.TestCoverageAndRobustness.test_many_unparsed_lines_is_incomplete) ... ok
test_missing_path_and_skipped_files_reported (test_hunt.TestCoverageAndRobustness.test_missing_path_and_skipped_files_reported) ... ok
test_mixed_timezones_and_out_of_order (test_hunt.TestCoverageAndRobustness.test_mixed_timezones_and_out_of_order) ... ok
test_readable_report_shows_completeness_banner (test_hunt.TestCoverageAndRobustness.test_readable_report_shows_completeness_banner) ... ok
test_rotated_names_discovered (test_hunt.TestCoverageAndRobustness.test_rotated_names_discovered) ... ok
test_xff_ignored_unless_proxy_trusted (test_hunt.TestCoverageAndRobustness.test_xff_ignored_unless_proxy_trusted) ... ok
test_blocks_without_success_are_not_bypass (test_hunt.TestDetections.test_blocks_without_success_are_not_bypass) ... ok
test_clean_log_exit_zero (test_hunt.TestDetections.test_clean_log_exit_zero) ... ok
test_directory_iis_and_out_dir (test_hunt.TestDetections.test_directory_iis_and_out_dir) ... ok
test_exclude_and_since (test_hunt.TestDetections.test_exclude_and_since) ... ok
test_known_artex_ua_is_high (test_hunt.TestDetections.test_known_artex_ua_is_high) ... ok
test_known_ip (test_hunt.TestDetections.test_known_ip) ... ok
test_machine_pace_and_sweep (test_hunt.TestDetections.test_machine_pace_and_sweep) ... ok
test_no_lines_exit_4 (test_hunt.TestDetections.test_no_lines_exit_4) ... ok
test_numbered_shells_and_secret_probes (test_hunt.TestDetections.test_numbered_shells_and_secret_probes) ... ok
test_probe_then_allowed_is_high (test_hunt.TestDetections.test_probe_then_allowed_is_high) ... ok
test_query_secrets_redacted (test_hunt.TestDetections.test_query_secrets_redacted) ... ok
test_readable_report_runs (test_hunt.TestDetections.test_readable_report_runs) ... ok
test_spoof_and_scanner_review (test_hunt.TestDetections.test_spoof_and_scanner_review) ... ok
test_combined_line (test_hunt.TestParsing.test_combined_line) ... ok
test_gzip (test_hunt.TestParsing.test_gzip) ... ok
test_iis_w3c (test_hunt.TestParsing.test_iis_w3c) ... ok
test_json_lines_and_waf_action (test_hunt.TestParsing.test_json_lines_and_waf_action) ... ok
test_timestamp_offsets (test_hunt.TestParsing.test_timestamp_offsets) ... ok
----------------------------------------------------------------------
Ran 36 tests in 2.995s
OK
```

## Python 3.12.3
```
test_no_false_positive_on_normal_queries (test_hunt.TestClassify.test_no_false_positive_on_normal_queries) ... ok
test_payloads (test_hunt.TestClassify.test_payloads) ... ok
test_artex_word_boundary (test_hunt.TestCoverageAndRobustness.test_artex_word_boundary) ... ok
test_benign_monitor_not_flagged (test_hunt.TestCoverageAndRobustness.test_benign_monitor_not_flagged) ... ok
test_clean_complete_run_reports_coverage (test_hunt.TestCoverageAndRobustness.test_clean_complete_run_reports_coverage) ... ok
test_complete_run_says_complete (test_hunt.TestCoverageAndRobustness.test_complete_run_says_complete) ... ok
test_corrupt_gzip_is_incomplete_not_clean (test_hunt.TestCoverageAndRobustness.test_corrupt_gzip_is_incomplete_not_clean) ... ok
test_csv_formula_neutralised (test_hunt.TestCoverageAndRobustness.test_csv_formula_neutralised) ... ok
test_exit2_with_incomplete_input_is_flagged (test_hunt.TestCoverageAndRobustness.test_exit2_with_incomplete_input_is_flagged) ... ok
test_findings_take_precedence_over_incomplete (test_hunt.TestCoverageAndRobustness.test_findings_take_precedence_over_incomplete) ... ok
test_ipv6_clients (test_hunt.TestCoverageAndRobustness.test_ipv6_clients) ... ok
test_large_file (test_hunt.TestCoverageAndRobustness.test_large_file) ... ok
test_many_unparsed_lines_is_incomplete (test_hunt.TestCoverageAndRobustness.test_many_unparsed_lines_is_incomplete) ... ok
test_missing_path_and_skipped_files_reported (test_hunt.TestCoverageAndRobustness.test_missing_path_and_skipped_files_reported) ... ok
test_mixed_timezones_and_out_of_order (test_hunt.TestCoverageAndRobustness.test_mixed_timezones_and_out_of_order) ... ok
test_readable_report_shows_completeness_banner (test_hunt.TestCoverageAndRobustness.test_readable_report_shows_completeness_banner) ... ok
test_rotated_names_discovered (test_hunt.TestCoverageAndRobustness.test_rotated_names_discovered) ... ok
test_xff_ignored_unless_proxy_trusted (test_hunt.TestCoverageAndRobustness.test_xff_ignored_unless_proxy_trusted) ... ok
test_blocks_without_success_are_not_bypass (test_hunt.TestDetections.test_blocks_without_success_are_not_bypass) ... ok
test_clean_log_exit_zero (test_hunt.TestDetections.test_clean_log_exit_zero) ... ok
test_directory_iis_and_out_dir (test_hunt.TestDetections.test_directory_iis_and_out_dir) ... ok
test_exclude_and_since (test_hunt.TestDetections.test_exclude_and_since) ... ok
test_known_artex_ua_is_high (test_hunt.TestDetections.test_known_artex_ua_is_high) ... ok
test_known_ip (test_hunt.TestDetections.test_known_ip) ... ok
test_machine_pace_and_sweep (test_hunt.TestDetections.test_machine_pace_and_sweep) ... ok
test_no_lines_exit_4 (test_hunt.TestDetections.test_no_lines_exit_4) ... ok
test_numbered_shells_and_secret_probes (test_hunt.TestDetections.test_numbered_shells_and_secret_probes) ... ok
test_probe_then_allowed_is_high (test_hunt.TestDetections.test_probe_then_allowed_is_high) ... ok
test_query_secrets_redacted (test_hunt.TestDetections.test_query_secrets_redacted) ... ok
test_readable_report_runs (test_hunt.TestDetections.test_readable_report_runs) ... ok
test_spoof_and_scanner_review (test_hunt.TestDetections.test_spoof_and_scanner_review) ... ok
test_combined_line (test_hunt.TestParsing.test_combined_line) ... ok
test_gzip (test_hunt.TestParsing.test_gzip) ... ok
test_iis_w3c (test_hunt.TestParsing.test_iis_w3c) ... ok
test_json_lines_and_waf_action (test_hunt.TestParsing.test_json_lines_and_waf_action) ... ok
test_timestamp_offsets (test_hunt.TestParsing.test_timestamp_offsets) ... ok
----------------------------------------------------------------------
Ran 36 tests in 2.926s
OK
```

## Python 3.13.18
```
test_no_false_positive_on_normal_queries (test_hunt.TestClassify.test_no_false_positive_on_normal_queries) ... ok
test_payloads (test_hunt.TestClassify.test_payloads) ... ok
test_artex_word_boundary (test_hunt.TestCoverageAndRobustness.test_artex_word_boundary) ... ok
test_benign_monitor_not_flagged (test_hunt.TestCoverageAndRobustness.test_benign_monitor_not_flagged) ... ok
test_clean_complete_run_reports_coverage (test_hunt.TestCoverageAndRobustness.test_clean_complete_run_reports_coverage) ... ok
test_complete_run_says_complete (test_hunt.TestCoverageAndRobustness.test_complete_run_says_complete) ... ok
test_corrupt_gzip_is_incomplete_not_clean (test_hunt.TestCoverageAndRobustness.test_corrupt_gzip_is_incomplete_not_clean) ... ok
test_csv_formula_neutralised (test_hunt.TestCoverageAndRobustness.test_csv_formula_neutralised) ... ok
test_exit2_with_incomplete_input_is_flagged (test_hunt.TestCoverageAndRobustness.test_exit2_with_incomplete_input_is_flagged) ... ok
test_findings_take_precedence_over_incomplete (test_hunt.TestCoverageAndRobustness.test_findings_take_precedence_over_incomplete) ... ok
test_ipv6_clients (test_hunt.TestCoverageAndRobustness.test_ipv6_clients) ... ok
test_large_file (test_hunt.TestCoverageAndRobustness.test_large_file) ... ok
test_many_unparsed_lines_is_incomplete (test_hunt.TestCoverageAndRobustness.test_many_unparsed_lines_is_incomplete) ... ok
test_missing_path_and_skipped_files_reported (test_hunt.TestCoverageAndRobustness.test_missing_path_and_skipped_files_reported) ... ok
test_mixed_timezones_and_out_of_order (test_hunt.TestCoverageAndRobustness.test_mixed_timezones_and_out_of_order) ... ok
test_readable_report_shows_completeness_banner (test_hunt.TestCoverageAndRobustness.test_readable_report_shows_completeness_banner) ... ok
test_rotated_names_discovered (test_hunt.TestCoverageAndRobustness.test_rotated_names_discovered) ... ok
test_xff_ignored_unless_proxy_trusted (test_hunt.TestCoverageAndRobustness.test_xff_ignored_unless_proxy_trusted) ... ok
test_blocks_without_success_are_not_bypass (test_hunt.TestDetections.test_blocks_without_success_are_not_bypass) ... ok
test_clean_log_exit_zero (test_hunt.TestDetections.test_clean_log_exit_zero) ... ok
test_directory_iis_and_out_dir (test_hunt.TestDetections.test_directory_iis_and_out_dir) ... ok
test_exclude_and_since (test_hunt.TestDetections.test_exclude_and_since) ... ok
test_known_artex_ua_is_high (test_hunt.TestDetections.test_known_artex_ua_is_high) ... ok
test_known_ip (test_hunt.TestDetections.test_known_ip) ... ok
test_machine_pace_and_sweep (test_hunt.TestDetections.test_machine_pace_and_sweep) ... ok
test_no_lines_exit_4 (test_hunt.TestDetections.test_no_lines_exit_4) ... ok
test_numbered_shells_and_secret_probes (test_hunt.TestDetections.test_numbered_shells_and_secret_probes) ... ok
test_probe_then_allowed_is_high (test_hunt.TestDetections.test_probe_then_allowed_is_high) ... ok
test_query_secrets_redacted (test_hunt.TestDetections.test_query_secrets_redacted) ... ok
test_readable_report_runs (test_hunt.TestDetections.test_readable_report_runs) ... ok
test_spoof_and_scanner_review (test_hunt.TestDetections.test_spoof_and_scanner_review) ... ok
test_combined_line (test_hunt.TestParsing.test_combined_line) ... ok
test_gzip (test_hunt.TestParsing.test_gzip) ... ok
test_iis_w3c (test_hunt.TestParsing.test_iis_w3c) ... ok
test_json_lines_and_waf_action (test_hunt.TestParsing.test_json_lines_and_waf_action) ... ok
test_timestamp_offsets (test_hunt.TestParsing.test_timestamp_offsets) ... ok
----------------------------------------------------------------------
Ran 36 tests in 2.686s
OK
```
