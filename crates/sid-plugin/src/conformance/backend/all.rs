// SPDX-License-Identifier: AGPL-3.0-only
//! One entry point to the complete storage contract: a harness names a function
//! that builds its backend and gets one test per scenario, each on a backend of
//! its own.
//!
//! ```ignore
//! async fn setup() -> MyBackend { /* a new store */ }
//! sid_plugin::storage_conformance!(setup);
//! ```
//!
//! A backend whose stores share one server (a schema each on one database,
//! say) also names the function that removes a scenario's store once the
//! scenario ended, passed or not; its backend is `Clone`:
//!
//! ```ignore
//! async fn finish(backend: MyBackend, outcome: Result<(), tokio::task::JoinError>) {
//!     /* drop the store, then resume a panic in `outcome` */
//! }
//! sid_plugin::storage_conformance!(setup, finish);
//! ```
//!
//! Scenarios that need more than a backend (several instances, an audit log, a
//! way to age a row, ten thousand seeded profiles) take that from the harness
//! and are run by it.

/// Run `$scenario` on a backend of its own from `$setup`, then hand that
/// backend and the scenario's outcome to the harness's `$finish`, if any.
#[doc(hidden)]
#[macro_export]
macro_rules! __storage_run {
    ($setup:path, [], $scenario:path) => {
        $scenario(&$setup().await).await;
    };
    ($setup:path, [$finish:path], $scenario:path) => {{
        let backend = $setup().await;
        let outcome = ::tokio::spawn({
            let backend = ::core::clone::Clone::clone(&backend);
            async move { $scenario(&backend).await }
        })
        .await;
        $finish(backend, outcome).await;
    }};
}

/// One test per scenario of `$module`.
#[doc(hidden)]
#[macro_export]
macro_rules! __storage_scenarios {
    ($setup:ident $finish:tt, $module:ident: $($scenario:ident)*) => {
        mod $module {
            $(
                #[tokio::test]
                async fn $scenario() {
                    $crate::__storage_run!(
                        super::$setup,
                        $finish,
                        $crate::conformance::backend::$module::$scenario
                    );
                }
            )*
        }
    };
}

/// One test per scenario of the storage contract; see the [module](self).
#[macro_export]
macro_rules! storage_conformance {
    ($setup:ident) => {
        $crate::__storage_conformance!($setup []);
    };
    ($setup:ident, $finish:ident) => {
        $crate::__storage_conformance!($setup [$finish]);
    };
}

/// The storage contract's tests, each run as [`__storage_run`] runs it.
#[doc(hidden)]
#[macro_export]
macro_rules! __storage_conformance {
    ($setup:ident [$($finish:ident)?]) => {
        mod storage_contract {
            use super::$setup;
            $(use super::$finish;)?

            mod shared {
                $crate::__storage_shared_scenarios!(
                    super::super::$setup,
                    [$(super::super::$finish)?]
                );
            }

            $crate::__storage_scenarios!($setup [$(super::$finish)?],accepted_invitation:
                test_acceptance_returns_the_attached_data
                test_concurrent_acceptances_are_one
                test_ended_acceptances_are_freed
                test_a_used_up_invite_admits_its_registration
                test_acceptances_move_and_end_with_their_profile
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],admin_claim:
                test_last_administrator_cannot_request_closure
                test_last_administrator_assignment_is_kept
                test_closing_administrator_is_not_counted
                test_registration_claims_instance
                test_central_management_refuses_local_claims
                test_claimed_installation_stays_self_managed
                test_adoption_races_claim
                test_admin_claim_consumed_once
                test_claim_records_the_administrative_work
                test_central_installation_creates_its_work_once
                test_an_unenrolled_work_is_no_last_administrator
                test_an_adopted_installation_takes_its_prepared_work
                test_restore_keeps_the_prepared_work
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],application:
                test_application_roles_are_stored_together
                test_project_in_use_is_not_deleted
                test_concurrent_indicator_registration
                test_system_integration_exists_once
                test_application_update_and_list
                test_own_operation_is_kept_until_withdrawn
                test_records_update_from_the_object_they_were_created_with
                test_resource_update_and_retirement
                test_resource_access
                test_resource_access_scopes_replaced_while_expected
                test_concurrent_scope_replacements_apply_once
                test_scope_replacement_races_removal
                test_machine_user_resource_access
                test_resource_listing_and_import
                test_client_default_resource
                test_site_counts
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],application_pages:
                test_application_pages_follow_the_application
                test_a_requested_page_is_kept_as_bound
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],branding:
                test_branding_draft_write_contract
                test_branding_publish_contract
                test_branding_concurrent_publish
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],browser_session:
                test_ending_a_session_ends_what_it_authenticated
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],push_subscription:
                test_push_subscription_round_trip
                test_push_endpoint_has_one_holder
                test_push_subscription_follows_the_sign_out
                test_signing_out_everywhere_drops_every_push_subscription
                test_push_subscription_needs_its_live_session
                test_push_subscription_races_the_sign_out
                test_push_subscriptions_are_bounded
                test_deleting_a_profile_drops_its_push_subscriptions
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],ceremony_commit:
                test_a_mutation_consumes_its_ceremony
                test_a_changed_or_absent_ceremony_completes_nothing
                test_an_expired_ceremony_completes_nothing
                test_concurrent_completions_commit_once
                test_a_completed_command_is_answered_before_its_ceremony
                test_a_ceremony_state_commits_with_its_owed_work
                test_a_replacement_commits_with_its_owed_work
                test_concurrent_replacements_owe_once
                test_a_creation_never_replaces_a_live_state
                test_a_recorded_creation_is_not_made_again_after_its_state_expired
                test_concurrent_creations_owe_once
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],cleanup:
                test_delete_outbound_dlq_entry
                test_cleanup_expired_device_auth_codes
                test_delete_expired_magic_link_sessions
                test_delete_expired_reset_sessions
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],config:
                test_flow_configs
                test_email_provider_config
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],authorization_operation:
                test_authorization_operation_roundtrip
                test_approval_commits_its_consent
                test_approval_of_changed_values_is_stale
                test_an_admitted_identitys_decision_reads_its_kept_disclosure
                test_an_approval_commits_its_binding_disclosure
                test_an_approval_of_the_client_stands_on_the_disclosure_shown
                test_a_verified_decision_commits_its_binding_disclosure_once
                test_disclosure_evidence_is_kept_in_its_own_revision
                test_an_ended_disclosure_keeps_only_its_revision
                test_a_disclosure_commits_only_under_its_holders_assignment
                test_reapproval_after_revocation_grants_only_the_approval
                test_denial_grants_nothing
                test_approval_for_a_disabled_client_grants_nothing
                test_delayed_approval_after_a_disconnect_is_stale
                test_delayed_approval_after_a_claim_revocation_is_stale
                test_delayed_approval_after_a_grant_and_disconnect_is_refused
                test_decision_needs_its_session_and_lifetime
                test_concurrent_decisions_record_one
                test_completion_issues_one_code
                test_denial_and_expiry_at_completion
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],consent:
                test_consent_reads_back_grants_and_scopes
                test_create_consent_never_replaces
                test_change_claim_grant
                test_claim_grant_keeps_ended_consent_ended
                test_claim_grants_under_concurrency
                test_regranted_claim_is_an_unreviewed_snapshot
                test_profile_with_contacts_reads_one_state
                test_subscribed_delivery_commits_over_the_consent_read
                test_subscribed_delivery_yields_to_a_later_decision
                test_subscribed_delivery_under_concurrency
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],device:
                test_create_device_never_replaces
                test_rename_device_keeps_trust
                test_device_trust_changes
                test_device_trust_limit_under_concurrency
                test_device_by_fingerprint
                test_removing_a_device_ends_its_sessions
                test_a_session_of_a_removed_device_is_refused
                test_a_session_racing_its_devices_removal_ends_with_it
                test_removing_a_device_revokes_its_key
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],device_auth:
                test_device_auth_create_and_get
                test_device_auth_decided_once
                test_device_poll_interval
                test_device_code_needs_its_approving_session
                test_device_code_redeemed_once
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],device_enrollment:
                test_a_new_device_is_enrolled_with_its_key
                test_an_existing_device_is_enrolled_only_as_found
                test_a_rotation_replaces_only_the_binding_it_found
                test_a_revoked_key_is_replaced_only_by_an_enrollment_that_found_it
                test_an_enrollment_without_current_authority_commits_nothing
                test_a_sign_in_holds_only_with_the_assignment_it_rests_on
                test_a_revocation_holds_only_under_a_live_sign_in
                test_a_rotation_racing_a_revocation_settles
                test_a_device_binding_is_restored_as_stored
                test_concurrent_finishes_bind_once
                test_a_retried_finish_is_answered_by_its_outcome
                test_an_enrollment_binds_the_sessions_of_its_key
                test_a_session_of_an_enrolled_key_is_bound_when_stored
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],directory:
                test_directory_user_create_stores_everything
                test_directory_user_create_taken_login_writes_nothing
                test_directory_user_concurrent_create_single_winner
                test_directory_user_update_applies_every_change
                test_directory_rewrite_keeps_code_evidence_only_with_its_address
                test_directory_user_update_missing_writes_nothing
                test_directory_user_deprovision_ends_access
                test_directory_group_writes
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],directory_query:
                test_directory_filters_before_pagination
                test_directory_comparison_semantics
                test_directory_folds_unicode_case
                test_directory_local_logins
                test_directory_users_carry_their_attributes
                test_directory_phone_filter_follows_the_served_numbers
                test_directory_omits_retired_profiles
                test_directory_active_follows_use
                test_directory_relationship_activity
                test_directory_relationship_activity_is_its_own
                test_directory_membership_follows_its_grounds
                test_directory_group_replacement_is_the_origins_whole_set
                test_directory_management_and_a_write_at_once_both_settle
                test_directory_two_assignments_at_once_leave_one
                test_directory_membership_settles_under_races
                test_directory_resource_assigned_with_the_account
                test_directory_resource_deletion
                test_directory_resource_deletion_races_a_change
                test_directory_resources_are_carried
                test_directory_source_identifier_is_the_sources_own
                test_directory_source_identifier_is_unique_per_source
                test_directory_source_identifier_races_to_one_user
                test_directory_source_update_never_creates
                test_directory_source_retired_with_the_resource
                test_directory_management_follows_the_revision
                test_directory_management_change_fences_a_write
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],email_policy:
                test_email_key_written_only_under_the_active_revision
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],enrollment_policy:
                test_domain_restricted_needs_a_domain
                test_registration_admitted_by_the_stored_policy
                test_admission_records_its_source
                test_invite_creator_and_redemptions
                test_outside_identity_spends_its_invitation
                test_addressed_invite_spent_by_its_addressee
                test_enrollment_policy_stored_and_replaced
                test_enrollment_policy_revision_counts_committed_changes
                test_enrollment_policy_keeps_invite_range
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],login_settings:
                test_login_settings_stored_and_replaced
                test_login_settings_keep_admitted_sources
                test_login_settings_keep_the_status_policy
                test_login_settings_replace_only_what_was_read
                test_first_login_settings_write_races_without_failing
                test_login_settings_import_keeps_the_epoch
                test_login_settings_advance_the_login_policy_epoch
                test_login_settings_and_enrollment_policy_are_independent
                test_a_narrowing_write_ends_only_the_withdrawn_sessions
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],maintenance:
                test_maintenance_moves_only_from_its_revision
                test_maintenance_refuses_changes_and_keeps_sign_in
                test_concurrent_changes_never_commit_past_the_barrier
                test_maintenance_holder_releases_only_its_revision
                test_maintenance_keeps_the_held_platform_ca_set
                test_maintenance_holds_proof_expiry
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],web_settings:
                test_web_settings_stored_and_replaced
                test_web_settings_concurrent_writers
                test_web_settings_end_browser_sessions
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],site_enrollment:
                test_site_enrollment_held_and_renewed
                test_site_enrollment_replaces_only_what_was_read
                test_site_enrollment_is_bounded_and_apart
                test_a_confirmation_needs_its_records_certificate_held
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],admitted_disclosure:
                test_admitted_disclosure_keeps_the_holders_decisions
                test_admitted_disclosure_replaces_only_what_was_read
                test_admitted_disclosure_belongs_to_a_federated_reference
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],export_job:
                test_export_job_roundtrip
                test_only_a_ready_export_holds_an_archive
                test_export_job_status_transitions
                test_export_job_commits_owed_work
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],first_factor:
                test_first_factor_lands_on_the_assigned_account
                test_a_second_first_factor_is_refused
                test_concurrent_first_factors_commit_one
                test_first_factor_needs_a_stored_local_account
                test_first_factor_spends_its_enrollment_context
                test_first_factor_with_a_taken_login_writes_nothing
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],flow_action:
                test_flow_actions_listed_by_point_in_order
                test_flow_action_write_contract
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],group:
                test_create_group_never_replaces
                test_group_membership_roundtrip
                test_add_to_group_never_duplicates
                test_set_group_description_keeps_deleted_deleted
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],machine:
                test_create_machine_user_never_replaces
                test_machine_user_owner_round_trips
                test_update_machine_user_keeps_status
                test_transition_machine_user_is_compare_and_swap
                test_add_machine_credential_never_replaces
                test_add_machine_credential_limit_under_concurrency
                test_rotate_machine_credential
                test_revoke_machine_credential_is_scoped
                test_ended_machine_credential_leaves_its_place
                test_machine_credential_expiry_is_recorded_once
                test_machine_users_by_client_and_project
                test_machine_credentials_listing_and_expiry
                test_impersonation_grants
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],issued_subject:
                test_local_profile_is_issued_under_its_id
                test_federated_record_owns_its_received_subject
                test_released_assignment_releases_its_subject
                test_local_profile_keeps_its_id_when_unlinked
                test_held_subject_refuses_a_second_owner
                test_racing_writers_of_one_subject_converge
                test_racing_local_and_received_subject_converge
                test_imported_assignment_keeps_one_owner
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],operation:
                test_operation_completion_commits_with_effect
                test_update_records_the_state_it_left
                test_completed_operation_commits_nothing
                test_concurrent_duplicate_operation_commits_once
                test_operation_results_travel_between_stores
                test_terminal_abort_races_the_commit
                test_unchanged_mutation_records_its_completion
                test_device_trust_records_the_device_it_left
                test_failed_mutation_records_no_completion
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],organization:
                test_instance_organization_and_clients
                test_instance_organization_without_a_domain
                test_one_instance_organization_stored_by_racing_starters
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],principal_assignment:
                test_claim_does_not_change_assignment
                test_claim_with_proof_does_not_transfer
                test_claimant_view_carries_no_proof
                test_principals_of_profiles_match_each_profile
                test_login_handle_claim_is_conflict
                test_first_use_assigns_sole_claimant
                test_proof_expiry_keeps_assignment
                test_release_elects_nobody
                test_claimant_leaving_keeps_assignment
                test_sign_in_routes_only_the_holder
                test_profile_by_principal_is_assigned_holder
                test_federated_reference_is_registered_once
                test_federated_reference_holds_nothing_local
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],project:
                test_projects_count_and_listing
                test_oauth2_clients_by_project_paging
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],provisioning_connector:
                test_create_connector_never_replaces
                test_rename_connector_is_revision_checked
                test_transition_connector
                test_add_credential
                test_rotate_credential
                test_revoke_credential_is_scoped
                test_find_and_list
                test_client_id_and_credential_kind
                test_connector_fence_holds_writes_to_current_authority
                test_connector_fence_races_a_disable
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],role:
                test_create_role_never_replaces
                test_update_role_is_compare_and_swap
                test_oauth_client_role_assignment
                test_connector_role_assignment
                test_imported_assignment_keeps_its_connector_revision
                test_roles_by_project_and_name
                test_role_assignments_by_principal
                test_role_assignments_of_profiles
                test_held_role_assignments_and_roles
                test_expiring_role_assignments
                test_cedar_policies_by_scope
                test_administrative_assignment
                test_fenced_assignment
                test_withheld_grant_never_reaches_its_grantor
                test_fenced_role_edit
                test_create_role_assignment_never_replaces
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],assignment_set:
                test_every_change_moves_the_set
                test_replacement_is_conditional
                test_replacement_is_fenced
                test_replacement_keeps_an_administrator
                test_concurrent_replacements_serialize
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],service_binding:
                test_binding_is_stable
                test_bindings_are_pairwise
                test_concurrent_first_use_allocates_once
                test_concurrent_scopes_get_distinct_indexes
                test_binding_import_keeps_identity
                test_binding_import_conflict
                test_binding_needs_profile
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],revocation:
                test_revoke_profile_ends_everything_in_one_transition
                test_revoke_profile_ends_issued_links
                test_revoke_profile_ends_started_sign_ins
                test_reset_racing_a_revocation_leaves_no_password
                test_revoke_profile_over_a_changed_profile_writes_nothing
                test_concurrent_revocations_apply_once
                test_end_client_sessions_ends_only_that_client
                test_end_all_sessions_leaves_none
                test_list_active_sessions_filters
                test_session_activity_keeps_what_was_active
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],session:
                test_create_session_never_replaces
                test_record_authentication_keeps_ended_session_ended
                test_record_authentication_is_compare_and_swap
                test_record_authentication_refuses_expired_session
                test_record_authentication_rotates_the_browser_credential
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],session_elevation:
                test_session_elevation_roundtrip
                test_session_base_level_refuses_step_up_levels
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],transfer:
                test_principals_move_as_stored
                test_quarantined_key_restores_at_its_revision
                test_email_policy_activation_moves
                test_quarantine_moves_as_stored
                test_user_handles_move_as_stored
                test_profile_restores_at_its_revision
                test_signals_move_as_stored
                test_login_policy_epoch_moves
                test_sign_in_records_move_as_stored
                test_enrollment_records_move_as_stored
                test_connector_credentials_move_as_stored
                test_flow_action_restores_at_its_revision
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],upstream:
                test_upstream_provider_write_contract
                test_upstream_identity_never_relinked
                test_a_session_commits_only_under_its_upstream_link
                test_record_upstream_login_counts_every_login
                test_enabled_providers_and_identities_by_profile
            );
            $crate::__storage_scenarios!($setup [$(super::$finish)?],work:
                test_magic_link_consumed_once
                test_session_limit_evicts_oldest
                test_session_end_owes_client_logout
                test_expired_role_assignments_owe_event
                test_mutation_commits_owed_work
                test_dead_delivery_replay_commits_once_per_command
            );
        }
    };
}

/// One test per scenario kept directly in [`backend`](super).
#[doc(hidden)]
#[macro_export]
macro_rules! __storage_shared_scenarios {
    ($setup:path, $finish:tt) => {
        $crate::__storage_shared_scenarios!(@tests $setup, $finish;
            test_profile_create_and_get test_profile_get_by_username test_profile_get_by_email
            test_profile_get_nonexistent test_profile_get_by_email_not_found
            test_profile_get_by_username_not_found test_profile_update test_profile_delete
            test_profile_delete_takes_its_reported_sessions
            test_profile_list test_profile_list_pages_cover_each_profile_once
            test_profile_username_uniqueness test_session_save_and_get test_role_roundtrip
            test_many_roles_read_at_once test_cedar_policy_write_contract test_project_write_contract
            test_profile_grant_write_contract test_ensure_system_project_concurrent
            test_cedar_policy_concurrent_update test_consent_roundtrip
            test_invite_list_pages_cover_each_invite_once test_invite_lifecycle test_invite_search
            test_received_invitations test_invite_keeps_its_first_receiver
            test_registration_source_roundtrip test_access_request_decided_once
            test_access_request_approval_grants_the_role test_device_attestation_roundtrip
            test_revoked_key_clears_hardware_attestation test_security_signals_persist
            test_login_history_signals test_integrity_counts_ignore_group_assignments
            test_password_reset_completes_once test_password_change_replaces_sessions
            test_password_reset_ends_and_fences_old_sign_ins
            test_scim_outbound_roundtrip
            test_notification_preferences_roundtrip
            test_session_delete_by_profile test_session_get_nonexistent test_ensure_system_project
            test_cannot_delete_system_project test_oauth2_client_save_and_get
            test_oauth2_client_update test_oauth2_client_settings_roundtrip
            test_oauth2_client_keys_rotate test_oauth2_client_update_keeps_deleted_deleted
            test_oauth2_client_update_is_compare_and_swap test_oauth2_client_create_never_replaces
            test_oauth2_client_concurrent_create test_oauth2_client_full_roundtrip
            test_iat_save_get_list_revoke test_register_dynamic_client
            test_register_dynamic_client_conflict_counts_nothing
            test_register_dynamic_client_concurrent_limit test_closure_request_roundtrip
            test_closure_request_moves_with_profile test_key_version_insert_once
            test_key_version_concurrent_insert test_list_credentials_by_type_pages
            test_oauth2_client_not_found test_refresh_token_save_never_replaces
            test_magic_link_crud test_reset_session_create_never_replaces test_pat_crud
            test_create_pat_never_replaces test_create_pat_active_limit_under_concurrency
            test_record_pat_use_only_when_usable test_pat_listing_and_profile_revocation
            test_revoke_unused_pats test_principal_save_and_get test_principal_list_by_profile
            test_principal_get_profile_by_principal test_principal_delete
            test_principal_username_federated test_principal_source_field_roundtrip
            test_principal_source_contact_fk_roundtrip test_principal_quarantine_roundtrip
            test_principal_get_by_value test_principal_bindings_crud
            test_principal_count_active_bindings test_removing_shared_principal_keeps_other_holder
            test_profile_phone_roundtrip test_profile_email_roundtrip test_primary_contacts_batch
            test_profiles_by_ids
            test_get_profile_by_email_via_join test_multiple_phones_per_profile
            test_phone_extension test_register_profile_commits_all
            test_register_profile_without_credential test_register_profile_without_username
            test_register_profile_conflict_writes_nothing test_end_legacy_migration_is_one_write
            test_profile_metadata_roundtrip test_delete_profile_grant
            test_profile_lifecycle_scans test_set_primary_profile_email
            test_register_profile_concurrent_single_winner
            test_register_profile_with_confirmed_email_and_user_handle
            test_confirm_profile_email_by_code
        );
    };
    (@tests $setup:path, $finish:tt; $($scenario:ident)*) => {
        $(
            #[tokio::test]
            async fn $scenario() {
                $crate::__storage_run!(
                    $setup,
                    $finish,
                    $crate::conformance::backend::$scenario
                );
            }
        )*
    };
}
