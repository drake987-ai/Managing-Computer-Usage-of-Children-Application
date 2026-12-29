# Ma trận kiểm thử: tiêu chí nghiệm thu và bằng chứng

Tài liệu này cho biết mỗi yêu cầu của đề được kiểm chứng bằng test nào, và phần nào còn phải kiểm tra bằng tay trên máy ảo Windows của nhóm.

**Tình trạng ngày 2026-12-29:** 46 yêu cầu, trong đó 25 đã kiểm chứng tự động, 10 đã thử thêm trên máy ảo, 11 còn phần thủ công. Kết quả máy ảo lấy từ `docs/BaoCao.docx` (Bảng 16), `docs/BaoCaoKyThuatMang.pdf` và `docs/measurements/`.

| Loại test | Đề yêu cầu | Hiện có |
|---|---|---|
| Unit (`tests/unit/`) | ≥ 15 | 388 hàm test |
| Tích hợp (`tests/integration/`) | ≥ 5 kịch bản | 184 hàm test |

Chạy toàn bộ: `python -m pytest -q -m "not admin"`. Pytest báo số ca lớn hơn số hàm vì một hàm có thể chạy với nhiều bộ dữ liệu.

**Cách đọc cột Trạng thái**
- ✅ Tự động: test tự động kiểm được tiêu chí.
- ✅ Đã thử trên máy ảo: có test tự động và đã quan sát trên Windows thật.
- 🟡 Còn phần thủ công: logic đã có test, nhưng tiêu chí còn cần quan sát hoặc đo trên Windows thật, hoặc còn thiếu tài liệu. Việc còn lại ghi ở cột cuối.

Test agent dùng đồng hồ giả và lớp Windows giả ở những chỗ cần quyền quản trị (khóa màn hình, đổi DNS, tường lửa). Vì vậy test xanh không thay cho kiểm tra trên máy ảo.

Các bước kiểm tra F1 và F2 trên máy ảo, kèm bảng ghi kết quả, nằm trong `docs/phu-luc/NGHIEM_THU.md`. Kết quả đo của script nằm trong `docs/measurements/nghiem_thu.csv`.

## 1. Quản lý thời gian (F1)

| Mã | Tiêu chí nghiệm thu | Test chính | Trạng thái | Việc còn lại / ghi chú |
|---|---|---|---|---|
| F1-1 | Quota 3 phút → khóa đúng hạn; ngày thường/cuối tuần riêng | `test_agent_engine.py::test_quota_3_minutes_locks_on_time_with_warning_and_grace`<br>`test_agent_engine.py::test_quota_without_grace_locks_exactly_at_limit`<br>`test_agent_engine.py::test_weekend_uses_weekend_quota`<br>`test_study_group_and_ipc.py::test_daily_quota_locks_even_in_a_study_app`<br>`test_agent_runtime.py::test_three_minute_quota_locks_on_time_with_warning_and_explanation` | ✅ Đã thử trên máy ảo | Khóa sau 61,5 giây ân hạn |
| F1-2 | Ma trận 7×48; ngoài khung giờ → khóa trong 5 giây | `test_agent_engine.py::test_slot_boundaries_2330_and_midnight_wrap`<br>`test_agent_engine.py::test_login_outside_schedule_locks_immediately`<br>`test_agent_lock.py::test_engine_plus_controller_lock_within_5s`<br>`test_agent_lock.py::test_child_unlocks_during_lock_period_is_locked_again_within_5s` | ✅ Đã thử trên máy ảo | Khóa 0,4 giây sau khi agent quyết định; khóa lại sau 2,5–3,2 giây |
| F1-3 | Sai số ≤ ±30 giây/giờ; không tính khi khóa máy hoặc nghỉ > 5 phút | `test_agent_usage.py::test_one_hour_of_active_use_counts_one_hour`<br>`test_agent_usage.py::test_locked_session_is_not_counted`<br>`test_agent_usage.py::test_idle_over_5_minutes_stops_counting` | 🟡 Còn phần thủ công | Mới đo tối đa 2,5 phút (lệch dưới 1,2 giây); cần đo đủ 60 phút |
| F1-4 | Cảnh báo 10, 5, 1 phút; ân hạn 60 giây | `test_agent_engine.py::test_warnings_10_5_1_fire_once_each`<br>`test_agent_engine.py::test_schedule_end_warns_then_grace_then_lock`<br>`test_agent_ipc.py::test_state_reports_grace_and_offline` | 🟡 Còn phần thủ công | Ân hạn đạt; chưa thấy thông báo nổi ở mốc 5 và 1 phút, chưa thử mốc 10 phút |
| F1-5 | Lùi đồng hồ 3 giờ: quota không tăng, sự kiện được ghi nhận | `test_agent_timekeeper.py::test_turning_clock_back_3h_is_detected_and_does_not_add_quota`<br>`test_agent_timekeeper.py::test_clock_turned_back_while_stopped_is_caught`<br>`test_agent_sync_loop.py::test_clock_tamper_reported_to_server_audit` | ✅ Đã thử trên máy ảo | Lùi 3 giờ: giờ còn lại không tăng, server ghi −10.801 giây |
| F1-6 | Hai bộ đếm nhóm app độc lập | `test_agent_engine.py::test_group_counters_are_independent_and_study_is_unlimited`<br>`test_agent_engine.py::test_group_budget_blocks_only_that_group`<br>`test_study_group_and_ipc.py::test_study_time_counts_toward_the_daily_quota` | ✅ Tự động | — |

## 2. Lọc ứng dụng và website (F2)

| Mã | Tiêu chí nghiệm thu | Test chính | Trạng thái | Việc còn lại / ghi chú |
|---|---|---|---|---|
| F2-1 | Đổi tên `notepad.exe` → `game.exe` vẫn bị nhận diện (SHA-256) | `test_agent_apps.py::test_renamed_notepad_still_blocked_by_hash`<br>`test_acceptance_tool.py::test_dashboard_form_can_send_a_hash_rule`<br>`test_agent_apps.py::test_real_process_renamed_copy_is_killed` | ✅ Đã thử trên máy ảo | `notepad.exe` đổi tên bị đóng sau 7,3 giây; ảnh thử với `PING.EXE`: `docs/measurements/f2-1/` |
| F2-2 | Kết thúc tiến trình và hiện cửa sổ giải thích | `test_agent_apps.py::test_real_process_renamed_copy_is_killed`<br>`test_agent_apps.py::test_relaunch_is_killed_every_time_but_explained_once_a_minute`<br>`test_agent_ipc.py::test_state_shows_lock_reason_who_set_it_and_new_notices` | ✅ Đã thử trên máy ảo | Ảnh: `docs/measurements/f2-1/sau-giai-thich.png` |
| F2-3 | Chặn ≥ 95% bộ 50 miền, 0 dương tính giả trên 20 miền giáo dục, gồm miền con | `test_agent_dns_proxy.py::test_block_50_and_edu_20_over_real_udp`<br>`test_agent_dns_rules.py::test_full_block_50_with_doh_is_at_least_95_percent`<br>`test_agent_dns_rules.py::test_education_set_has_zero_false_positives`<br>`test_agent_dns_rules.py::test_block_covers_domain_and_every_subdomain` | ✅ Đã thử trên máy ảo | 50/50 bị chặn; 0 chặn nhầm trong 18 miền có thật, 2 miền còn lại là tên mô phỏng |
| F2-4 | 6 nhóm, ≥ 200 mục, chính sách mặc định 6–11 tuổi | `test_categories.py::test_category_table_has_at_least_200_entries_in_all_6_groups`<br>`test_agent_dns_rules.py::test_default_policy_6_11_blocks_social_not_education`<br>`test_policy.py::test_new_child_gets_signed_default_policy_v1` | ✅ Tự động | — |
| F2-5 | SafeSearch bằng bản ghi DNS | `test_agent_dns_proxy.py::test_safesearch_answers_cname_then_strict_address`<br>`test_agent_dns_proxy.py::test_safesearch_youtube_and_plain_google_services` | 🟡 Còn phần thủ công | Phần DNS đạt 4/4 dịch vụ; chưa kiểm bằng trình duyệt |
| F2-6 | Chặn DoH, NXDOMAIN cho canary domain | `test_agent_dns_proxy.py::test_doh_canary_nxdomain_over_udp`<br>`test_agent_dns_rules.py::test_doh_endpoints_blocked_only_when_switch_on`<br>`test_agent_dns_rules.py::test_browser_policy_files_disable_doh` | 🟡 Còn phần thủ công | Đạt trên Edge; chưa thử Chrome |
| F2-7 | Đổi DNS sang 8.8.8.8 vẫn bị chặn hoặc nêu rõ giới hạn | `test_agent_dns_guard.py::test_manual_change_to_8888_is_detected_and_reset`<br>`test_agent_dns_guard.py::test_restore_puts_back_static_and_dhcp` | ✅ Đã thử trên máy ảo | Trẻ bị từ chối; admin đổi thì agent đặt lại sau 16 giây |
| F2-9 | Bộ miền kiểm thử an toàn, không có nội dung người lớn | `test_domain_datasets.py::test_simulated_hosts_use_only_reserved_test_names`<br>`test_categories.py::test_age_inappropriate_uses_only_simulated_domains` | ✅ Tự động | — |

## 3. Ghi nhận và báo cáo minh bạch (F3)

| Mã | Tiêu chí nghiệm thu | Test chính | Trạng thái | Việc còn lại / ghi chú |
|---|---|---|---|---|
| F3-1 | Sự kiện chỉ có 7 trường quy định; `subject` không phải URL | `test_events.py::test_event_table_has_only_f3_1_fields`<br>`test_events.py::test_url_or_free_text_subject_rejects_batch`<br>`test_events.py::test_unknown_type_extra_field_and_client_ids_rejected` | ✅ Tự động | — |
| F3-2 | Biểu đồ ngày/tuần, top 10 app và miền, số lần chặn, yêu cầu của trẻ | `test_reports_and_dashboard.py::test_report_has_one_point_per_day_and_top_10`<br>`test_reports_and_dashboard.py::test_parent_report_csv_and_idor_protection`<br>`test_child_requests.py::test_approve_more_time_sends_parent_minutes_and_answer` | ✅ Tự động | Ảnh giao diện: `demo/viewport375/` |
| F3-3 | Màn hình "Hôm nay em đã dùng gì", cùng dữ liệu với phụ huynh | `test_reports_and_dashboard.py::test_child_view_switch_and_nt5_parity`<br>`test_agent_ipc.py::test_today_has_usage_groups_and_schedule` | ✅ Đã thử trên máy ảo | Hình 10 trong `docs/BaoCao.docx` |
| F3-4 | Tự xóa sau 90 ngày; nút xóa toàn bộ trên server và agent | `test_retention.py::test_retention_deletes_only_rows_older_than_90_days`<br>`test_retention.py::test_purge_deletes_child_data_and_tells_agent`<br>`test_agent_storage.py::test_purge_erases_activity_keeps_today_and_rules` | ✅ Tự động | — |
| F3-5 | `PRIVACY.md` khớp mọi trường dữ liệu; có phiên bản cho trẻ | `test_privacy_doc.py::test_every_model_column_is_documented`<br>`test_privacy_doc.py::test_each_row_has_purpose_retention_audience`<br>`test_agent_storage.py::test_privacy_doc_covers_every_agent_column` | 🟡 Còn phần thủ công | Đã có phiên bản cho trẻ (mục 5); nhóm cần đọc duyệt |
| F3-6 | Xuất báo cáo tuần CSV | `test_reports_and_dashboard.py::test_parent_report_csv_and_idor_protection` | ✅ Tự động | — |

## 4. Agent, dashboard, cấu hình từ xa (F4)

| Mã | Tiêu chí nghiệm thu | Test chính | Trạng thái | Việc còn lại / ghi chú |
|---|---|---|---|---|
| F4-1 | 1 phụ huynh : n trẻ : m thiết bị | `test_parent_children_devices.py::test_one_parent_many_children_many_devices` | ✅ Tự động | — |
| F4-2 | Chính sách có hiệu lực trong 60 giây, lệnh khẩn trong 5 giây | `test_agent_ws.py::test_dashboard_click_reaches_agent_in_under_5_seconds`<br>`test_commands_ws.py::test_policy_change_pushes_policy_updated`<br>`test_agent_sync_loop.py::test_first_sync_fetches_policy_anchors_time_and_uploads` | 🟡 Còn phần thủ công | Đổi luật giữa hai máy: chậm nhất 2,6 giây (`docs/measurements/m4-service/`); lệnh khẩn mới đo trên một máy |
| F4-3 | Chính sách có phiên bản và chữ ký; agent từ chối bản bị sửa | `test_agent_sync_loop.py::test_tampered_policy_refused_last_good_kept`<br>`test_policy.py::test_edit_creates_new_version_old_one_unchanged`<br>`test_policy_schema.py::test_signature_detects_any_change_and_wrong_key` | ✅ Tự động | — |
| F4-4 | Audit: ai, lúc nào, IP, giá trị cũ/mới; trẻ xem được | `test_audit.py::test_parent_reads_who_when_ip_old_new`<br>`test_audit.py::test_child_view_sees_own_log_in_plain_words` | ✅ Tự động | — |
| F4-5 | Gỡ bằng mật khẩu phụ huynh, có ghi nhật ký | `test_uninstall_api.py::test_correct_password_is_accepted_and_audited`<br>`test_agent_service_host.py::test_uninstall_script_checks_password_before_touching_anything` | 🟡 Còn phần thủ công | Chạy `uninstall_service.ps1` trên VM |
| F4-6 | Tạm dừng mọi kiểm soát 2 giờ, có log | `test_agent_engine.py::test_parent_pause_turns_off_every_control_until_it_ends`<br>`test_agent_runtime.py::test_local_unlock_and_pause_lift_controls` | ✅ Tự động | — |

## 5. Bảo mật (F5)

| Mã | Tiêu chí nghiệm thu | Test chính | Trạng thái | Việc còn lại / ghi chú |
|---|---|---|---|---|
| F5-1 | Argon2id; ≥ 10 ký tự; khóa 15 phút sau 5 lần sai; giới hạn theo IP | `test_security.py::test_hash_is_argon2id_and_verifies`<br>`test_security.py::test_password_shorter_than_10_rejected`<br>`test_security.py::test_lockout_after_5_failures_for_15_minutes`<br>`test_auth_session.py::test_login_rate_limited_per_ip`<br>`test_admin_and_totp.py::test_optional_totp_2fa_full_lifecycle` | ✅ Tự động | — |
| F5-2 | Cookie HttpOnly/Secure/SameSite; hạn 12 giờ; logout; CSRF | `test_auth_session.py::test_login_sets_hardened_cookie`<br>`test_auth_session.py::test_expired_session_rejected`<br>`test_auth_session.py::test_logout_revokes_server_side`<br>`test_auth_session.py::test_write_without_csrf_is_forbidden` | ✅ Tự động | — |
| F5-3 | TLS 1.2+; agent ghim chứng chỉ | `test_tls_server.py::test_old_tls_versions_are_refused`<br>`test_agent_sync_client.py::test_server_with_other_ca_refused`<br>`test_agent_sync_tls.py::test_wrong_pin_refused_before_network` | ✅ Tự động | — |
| F5-4 | Access token 15 phút, refresh token, thu hồi khi gỡ thiết bị | `test_device_tokens.py::test_access_token_roundtrip_and_15_minute_expiry`<br>`test_enrollment.py::test_refresh_rotates_and_old_refresh_dies`<br>`test_enrollment.py::test_revoked_device_cannot_use_or_refresh_tokens` | ✅ Tự động | — |
| F5-5 | AES-GCM; khóa từ môi trường/DPAPI; băm bí mật thiết bị | `test_parent_children_devices.py::test_create_child_encrypts_nickname_and_audits`<br>`test_crypto.py::test_tampered_blob_rejected`<br>`test_config.py::test_non_development_requires_all_secrets`<br>`test_agent_sync_tls.py::test_real_dpapi_roundtrip` | ✅ Tự động | — |
| F5-6 | 3 vai trò; kiểm quyền sở hữu ở tầng truy vấn (IDOR) | `test_roles_idor.py::test_parent_cannot_read_other_familys_child`<br>`test_roles_idor.py::test_child_view_session_limited_to_child_routes`<br>`test_roles_idor.py::test_admin_role`<br>`test_scoping.py::test_owned_by_lookups_refuse_foreign_ids` | ✅ Tự động | — |
| F5-7 | Trẻ không thuộc Administrators; thư mục agent giới hạn quyền ghi | `test_agent_storage.py::test_production_dir_gets_acl`<br>`test_agent_storage.py::test_private_folder_acl_has_no_users` | 🟡 Còn phần thủ công | `icacls` và đọc thử bằng tài khoản trẻ |
| F5-8 | STRIDE ≥ 8 mối đe dọa | — | 🟡 Còn phần thủ công | Đã viết `docs/THREATMODEL.md` với 17 mối đe dọa; nhóm cần đọc duyệt |
| F5-9 | Không có chế độ ẩn; mất icon khay → tự dừng | `test_agent_tray_watch.py::test_tray_missing_stops_control_and_counting`<br>`test_agent_tray_watch.py::test_tray_back_resumes_control`<br>`test_heartbeat.py::test_no_tray_state_is_audited_once_per_window` | ✅ Đã thử trên máy ảo | Tắt khay: ngừng kiểm soát sau 30,2 giây. Phạm vi hợp pháp: `docs/THREATMODEL.md` mục 1 |

## 6. Giao thức (P)

| Mã | Tiêu chí nghiệm thu | Test chính | Trạng thái | Việc còn lại / ghi chú |
|---|---|---|---|---|
| P-1 | Mã ghép 8 ký tự, hạn 10 phút, dùng một lần | `test_device_tokens.py::test_enroll_code_shape`<br>`test_enrollment.py::test_enroll_returns_device_and_tokens_once`<br>`test_enrollment.py::test_expired_or_unknown_code_is_rejected`<br>`test_agent_sync_client.py::test_cli_enroll_over_real_tls` | ✅ Tự động | — |
| P-2 | Heartbeat 60 giây trả phiên bản luật và lệnh chờ | `test_heartbeat.py::test_heartbeat_returns_server_time_and_policy_version`<br>`test_agent_sync_loop.py::test_run_uses_backoff_when_offline_then_interval` | ✅ Tự động | — |
| P-3 | Lệnh khẩn qua WebSocket < 5 giây | `test_agent_ws.py::test_pending_command_delivered_over_wss_and_acked`<br>`test_commands_ws.py::test_lock_now_reaches_open_socket_under_one_second` | ✅ Tự động | Đo trên hai máy: xem F4-2 |
| P-4 | Mất mạng vẫn áp luật; đồng bộ lại không trùng | `test_agent_sync_loop.py::test_outage_then_resync_without_duplicates`<br>`test_agent_sync_loop.py::test_lost_reply_resend_is_deduplicated`<br>`test_agent_policy_verify.py::test_cache_survives_restart` | ✅ Đã thử trên máy ảo | Mất mạng 122 giây: đồng bộ lại, 0 sự kiện trùng |
| P-5 | Hành vi khi mất kết nối quá N ngày | `test_agent_offline.py::test_rules_stay_the_same_while_offline`<br>`test_agent_offline.py::test_expired_after_max_days_tells_child_to_ask_parent`<br>`test_agent_offline.py::test_correct_secret_after_expiry_lifts_rules_for_2_hours` | ✅ Tự động | — |

## 7. Nguyên tắc minh bạch với trẻ (NT)

| Mã | Tiêu chí nghiệm thu | Test chính | Trạng thái | Việc còn lại / ghi chú |
|---|---|---|---|---|
| NT1 | Icon khay luôn hiện; trẻ biết ứng dụng ghi nhận gì | `test_agent_service_host.py::test_tray_starts_at_logon_and_is_removed_on_uninstall`<br>`test_tray_ui.py::test_mascot_and_tray_assets_exist`<br>`test_tray_widgets.py::test_terms_must_be_scrolled_before_agreeing` | 🟡 Còn phần thủ công | Xem icon và thông báo khởi động trên VM |
| NT2 | Không lưu URL đầy đủ, tiêu đề cửa sổ, nội dung gõ | `test_agent_storage.py::test_event_subject_never_url`<br>`test_agent_storage.py::test_event_extra_fields_rejected`<br>`test_agent_usage.py::test_foreground_app_name_is_only_a_file_name`<br>`test_policy_schema.py::test_domains_must_be_host_names_not_urls` | ✅ Tự động | — |
| NT3 | Trẻ gửi yêu cầu và nhận phản hồi | `test_child_requests.py::test_child_asks_for_more_time_without_minutes_or_free_text`<br>`test_child_requests.py::test_deny_wrong_block_still_answers_the_child`<br>`test_agent_ipc.py::test_parent_answer_reaches_the_tray_as_text_and_toast` | ✅ Tự động | — |
| NT4 | Chặn/khóa luôn kèm lý do và người đặt luật | `test_agent_engine.py::test_every_lock_and_warning_explains_itself`<br>`test_agent_dns_rules.py::test_block_reason_names_group_and_who_set_it`<br>`test_agent_dns_proxy.py::test_events_and_notices` | ✅ Tự động | Hình ảnh hiển thị: xem F2-2 |
| NT5 | Trẻ xem cùng báo cáo và nhật ký đổi luật | `test_reports_and_dashboard.py::test_child_view_switch_and_nt5_parity`<br>`test_audit.py::test_child_view_sees_own_log_in_plain_words` | ✅ Tự động | — |
| NT6 | Trường học, 111, cứu hộ không bao giờ bị chặn | `test_categories.py::test_emergency_allowlist_covers_111_and_school`<br>`test_agent_dns_rules.py::test_emergency_allowlist_beats_every_rule`<br>`test_agent_dns_proxy.py::test_emergency_name_always_resolves` | 🟡 Còn phần thủ công | Nút khẩn cấp trên màn hình khóa Windows |

## 8. Năm kịch bản tích hợp tiêu biểu

| Kịch bản | Test |
|---|---|
| Ghép đôi → heartbeat → nhận luật đã ký → gửi sự kiện → nhận lệnh | `test_commands_ws.py::test_p1_exit_flow` |
| Mất mạng, dùng tiếp, có mạng lại, không trùng sự kiện | `test_agent_sync_loop.py::test_outage_then_resync_without_duplicates` |
| Phụ huynh bấm "Khóa ngay" → agent nhận qua TLS thật trong < 5 giây | `test_agent_ws.py::test_dashboard_click_reaches_agent_in_under_5_seconds` |
| Hỏi 50 miền cần chặn và 20 miền giáo dục qua proxy DNS thật (UDP) | `test_agent_dns_proxy.py::test_block_50_and_edu_20_over_real_udp` |
| Phụ huynh nhà khác không đọc được dữ liệu của trẻ | `test_roles_idor.py::test_parent_cannot_read_other_familys_child` |

## 9. Ngoài phạm vi ma trận

- F1-7 (thưởng giờ), F2-8 (proxy lọc theo đường dẫn) và F3-7 (gợi ý nghỉ mắt) là phần cộng thêm, không bắt buộc. F3-7 có test cài đặt và nhắc nghỉ; F1-7 và F2-8 không có test.
- Các mục đo đạc và phân tích mạng M1–M6 trình bày trong báo cáo kỹ thuật mạng.

`tests/unit/test_traceability.py` kiểm tra tự động rằng mọi test đều ghi mã yêu cầu, mọi test nêu ở đây đều tồn tại và mọi yêu cầu bắt buộc đều có một dòng.
