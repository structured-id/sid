// SPDX-License-Identifier: AGPL-3.0-only
//! The storage contract over CoordiNode. Each capability either runs on this
//! backend or is refused by name: a host reaching a capability the backend
//! does not hold gets an error naming it, never a partial effect.

use async_trait::async_trait;
use jiff::Timestamp;
use sid_core::models::anomaly_event::AnomalyEventRecord;
use sid_core::models::consent::{ConsentId, ConsentRecord};
use sid_core::models::device_attestation::{DeviceAttestation, DeviceAttestationId};
use sid_core::models::machine_user::MachineUserStatus;
use sid_core::models::organization::OrgId;
use sid_core::models::provisioning_connector::{
    ConnectorState, ProvisioningConnector, ProvisioningConnectorId, ProvisioningCredential,
    ProvisioningCredentialId,
};
use sid_core::models::{
    AccessRequest, AccessRequestId, AuthCodeRedemption, AuthorizationCode, BrowserSecretHash,
    CedarPolicy, CedarPolicyId, ClosureRequest, Credential, CredentialId, CredentialType, Device,
    DeviceAuthCodeId, DeviceAuthorizationCode, DeviceId, DeviceTrustChange, DirectoryGroupWrite,
    DirectoryUserWrite, EmailSettings, ExportJob, Group, GroupId, GroupMember, HistoryCommit,
    ImpersonationGrant, InitialAccessToken, InitialAccessTokenId, Invite, InviteFilter, InviteId,
    IssuerAuthority, IssuerHandle, IssuerId, IssuerSigningKey, MachineUser, MachineUserCredential,
    MachineUserId, MagicLinkSession, MutationContext, NewRegistration, OAuth2Client, OidcIssuer,
    OutboundDlqEntry, OutboundEntityType, PasswordHistory, PatId, PersonalAccessToken,
    PhoneSettings, PolicyScope, Principal, PrincipalBinding, PrincipalEntity, PrincipalId,
    PrincipalType, Profile, ProfileEmail, ProfileEmailId, ProfileGrant, ProfileGrantId, ProfileId,
    ProfileMetadata, ProfilePhone, ProfilePhoneId, Project, ProjectChange, ProjectId,
    ProtectedResource, RefreshToken, RegistrationSource, RegistrationSourceType, ResourceAccess,
    ResourceId, ResourceIndicator, Role, RoleAssignment, RoleAssignmentId, RoleId,
    ScimOutboundRecord, ScimOutboundTarget, ScimOutboundTargetId, Session, SessionAuthentication,
    SessionEnd, SessionId, SignInProof, UpstreamIdentity, UpstreamIdentityId, UpstreamLogin,
    UpstreamProvider, UpstreamProviderId,
};
use sid_core::{Error as SidError, Result};
use sid_plugin::storage::{JobLock, StorageBackend};
use sid_plugin::{
    ClientResourceRegistry, CredentialStore, GrantStore, IssuerStore, PrincipalStore,
    SignInHistoryStore,
};
use uuid::Uuid;

use super::CoordinodeBackend;

#[async_trait]
impl ClientResourceRegistry for CoordinodeBackend {
    async fn get_oauth2_client(&self, client_id: &str) -> Result<Option<OAuth2Client>> {
        CoordinodeBackend::get_oauth2_client(self, client_id).await
    }

    async fn get_protected_resource(&self, id: ResourceId) -> Result<Option<ProtectedResource>> {
        CoordinodeBackend::get_protected_resource(self, id).await
    }

    async fn protected_resource_by_indicator(
        &self,
        issuer: IssuerId,
        indicator: &ResourceIndicator,
    ) -> Result<Option<ProtectedResource>> {
        CoordinodeBackend::protected_resource_by_indicator(self, issuer, indicator).await
    }

    async fn resource_access(
        &self,
        client_id: &str,
        resource: ResourceId,
    ) -> Result<Option<ResourceAccess>> {
        CoordinodeBackend::resource_access(self, client_id, resource).await
    }

    async fn get_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> Result<Option<sid_core::models::Application>> {
        CoordinodeBackend::get_application(self, id).await
    }

    async fn update_protected_resource(
        &self,
        resource: &ProtectedResource,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_protected_resource(self, resource, ctx).await
    }
}

#[async_trait]
impl IssuerStore for CoordinodeBackend {
    async fn oidc_issuer_for(
        &self,
        authority: IssuerAuthority,
        recipient_org: OrgId,
    ) -> Result<Option<OidcIssuer>> {
        CoordinodeBackend::oidc_issuer_for(self, authority, recipient_org).await
    }

    async fn oidc_issuer_by_handle(&self, handle: &IssuerHandle) -> Result<Option<OidcIssuer>> {
        CoordinodeBackend::oidc_issuer_by_handle(self, handle).await
    }

    async fn insert_oidc_issuer(
        &self,
        issuer: &OidcIssuer,
        first_keys: &[IssuerSigningKey],
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::insert_oidc_issuer(self, issuer, first_keys, ctx).await
    }

    async fn oidc_issuer_signing_keys(&self, issuer: IssuerId) -> Result<Vec<IssuerSigningKey>> {
        CoordinodeBackend::oidc_issuer_signing_keys(self, issuer).await
    }

    async fn list_oidc_issuers(&self) -> Result<Vec<OidcIssuer>> {
        CoordinodeBackend::list_oidc_issuers(self).await
    }

    async fn import_oidc_issuer(
        &self,
        issuer: &OidcIssuer,
        keys: &[IssuerSigningKey],
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_oidc_issuer(self, issuer, keys, ctx).await
    }

    async fn add_oidc_issuer_signing_key(
        &self,
        key: &IssuerSigningKey,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::add_oidc_issuer_signing_key(self, key, ctx).await
    }

    async fn record_oidc_issuer_signing_key_published(
        &self,
        issuer: IssuerId,
        key_id: &str,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<Option<jiff::Timestamp>> {
        CoordinodeBackend::record_oidc_issuer_signing_key_published(self, issuer, key_id, at, ctx)
            .await
    }

    async fn activate_oidc_issuer_signing_key(
        &self,
        issuer: IssuerId,
        key_id: &str,
        published_by: jiff::Timestamp,
        at: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<std::result::Result<IssuerSigningKey, sid_core::models::KeyActivationRefusal>> {
        CoordinodeBackend::activate_oidc_issuer_signing_key(
            self,
            issuer,
            key_id,
            published_by,
            at,
            ctx,
        )
        .await
    }
}

#[async_trait]
impl GrantStore for CoordinodeBackend {
    type Owner = ProfileId;

    async fn create_session_atomic(
        &self,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<SignInProof<'_>>,
        ctx: MutationContext,
    ) -> Result<Vec<SessionId>> {
        CoordinodeBackend::create_session_atomic(self, session, max_sessions, proved_by, None, ctx)
            .await
    }

    async fn complete_pending_session(
        &self,
        pending: SessionId,
        end: &SessionEnd,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<SignInProof<'_>>,
        binds: Option<&Credential>,
        ctx: MutationContext,
    ) -> Result<Vec<SessionId>> {
        CoordinodeBackend::create_session_atomic(
            self,
            session,
            max_sessions,
            proved_by,
            Some((pending, end, binds)),
            ctx,
        )
        .await
    }

    async fn get_session(&self, id: SessionId) -> Result<Option<Session>> {
        CoordinodeBackend::get_session(self, id).await
    }

    async fn get_session_by_browser_secret(
        &self,
        hash: &BrowserSecretHash,
    ) -> Result<Option<Session>> {
        CoordinodeBackend::get_session_by_browser_secret(self, hash).await
    }

    async fn list_sessions(&self, owner: &ProfileId) -> Result<Vec<Session>> {
        CoordinodeBackend::list_sessions(self, *owner).await
    }

    async fn report_application_session(
        &self,
        report: &sid_core::models::ApplicationSessionReport,
        ctx: MutationContext,
    ) -> Result<sid_core::models::ReportOutcome> {
        CoordinodeBackend::report_application_session(self, report, ctx).await
    }

    async fn list_application_sessions(
        &self,
        owner: &ProfileId,
    ) -> Result<Vec<sid_core::models::ReportedApplicationSession<ProfileId>>> {
        CoordinodeBackend::list_application_sessions(self, *owner).await
    }

    async fn import_application_session(
        &self,
        report: &sid_core::models::ReportedApplicationSession<ProfileId>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_application_session(self, report, ctx).await
    }

    async fn touch_session(&self, id: SessionId, at: Timestamp) -> Result<()> {
        CoordinodeBackend::touch_session(self, id, at).await
    }

    async fn delete_session(
        &self,
        id: SessionId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<SessionId>> {
        CoordinodeBackend::delete_session(self, id, end, ctx).await
    }

    async fn get_refresh_token_by_hash(&self, token_hash: &[u8]) -> Result<Option<RefreshToken>> {
        CoordinodeBackend::get_refresh_token_by_hash(self, token_hash).await
    }

    async fn revoke_refresh_tokens_by_session(
        &self,
        session_id: SessionId,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::revoke_refresh_tokens_by_session(self, session_id, ctx).await
    }

    async fn revoke_refresh_tokens_by_family(
        &self,
        family_id: Uuid,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::revoke_refresh_tokens_by_family(self, family_id, ctx).await
    }

    async fn rotate_refresh_token(
        &self,
        old_id: Uuid,
        new: &RefreshToken,
        grace_expires_at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::rotate_refresh_token(self, old_id, new, grace_expires_at, ctx).await
    }

    async fn native_generation_by_credential(
        &self,
        hash: &[u8],
    ) -> Result<Option<sid_core::models::NativePresented>> {
        CoordinodeBackend::native_generation_by_credential(self, hash).await
    }

    async fn rotate_native_generation(
        &self,
        rotation: sid_core::models::NativeRotation<'_>,
        ctx: MutationContext,
    ) -> Result<sid_core::models::NativeRotationOutcome> {
        CoordinodeBackend::rotate_native_generation(self, rotation, ctx).await
    }

    async fn export_session_grants(
        &self,
        id: SessionId,
    ) -> Result<sid_core::models::SessionGrants> {
        CoordinodeBackend::export_session_grants(self, id).await
    }

    async fn import_session_grants(
        &self,
        grants: &sid_core::models::SessionGrants,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_session_grants(self, grants, ctx).await
    }

    async fn create_auth_code(&self, code: &AuthorizationCode, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_auth_code(self, code, ctx).await
    }

    async fn get_auth_code_by_hash(&self, code_hash: &[u8]) -> Result<Option<AuthorizationCode>> {
        CoordinodeBackend::get_auth_code_by_hash(self, code_hash).await
    }

    async fn redeem_auth_code(
        &self,
        code_hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        ctx: MutationContext,
    ) -> Result<AuthCodeRedemption> {
        CoordinodeBackend::redeem_auth_code(self, code_hash, session, refresh_token, ctx).await
    }
}

#[async_trait]
impl CredentialStore for CoordinodeBackend {
    type Owner = ProfileId;

    async fn get_credential(&self, id: CredentialId) -> Result<Option<Credential>> {
        CoordinodeBackend::get_credential(self, id).await
    }

    async fn get_credentials_by_profile(
        &self,
        profile_id: ProfileId,
        credential_type: Option<CredentialType>,
    ) -> Result<Vec<Credential>> {
        CoordinodeBackend::get_credentials_by_profile(self, profile_id, credential_type).await
    }

    async fn holds_opaque_credentials(&self) -> Result<bool> {
        CoordinodeBackend::holds_opaque_credentials(self).await
    }

    async fn create_credential(&self, credential: &Credential, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_credential(self, credential, ctx).await
    }

    async fn set_credential_label(
        &self,
        id: CredentialId,
        label: Option<&str>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_credential_label(self, id, label, ctx).await
    }

    async fn change_password(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential,
        history: Option<&HistoryCommit>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::change_password(self, id, expected, new, history, ctx).await
    }

    async fn get_password_history(&self, owner: ProfileId) -> Result<PasswordHistory> {
        CoordinodeBackend::get_password_history(self, owner).await
    }

    async fn history_write_cutoff(&self) -> Result<Option<Timestamp>> {
        CoordinodeBackend::history_write_cutoff(self).await
    }

    async fn raise_history_write_cutoff(
        &self,
        not_before: Timestamp,
        ctx: MutationContext,
    ) -> Result<Timestamp> {
        CoordinodeBackend::raise_history_write_cutoff(self, not_before, ctx).await
    }

    async fn reseal_credential_data(
        &self,
        id: CredentialId,
        expected: &[u8],
        data: &[u8],
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::reseal_credential_data(self, id, expected, data, ctx).await
    }

    async fn mark_credential_used(&self, id: CredentialId, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::mark_credential_used(self, id, ctx).await
    }

    async fn replace_credential_data(
        &self,
        id: CredentialId,
        expected: &[u8],
        data: &[u8],
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::replace_credential_data(self, id, expected, data, ctx).await
    }

    async fn replace_credential(
        &self,
        credential: &Credential,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::replace_credential(self, credential, ctx).await
    }

    async fn enroll_credential(
        &self,
        credential: &Credential,
        recovery: Option<&Credential>,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::enroll_credential(self, credential, recovery, ctx).await
    }

    async fn delete_credential(&self, id: CredentialId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_credential(self, id, ctx).await
    }

    async fn revoke_credential(
        &self,
        id: CredentialId,
        ctx: MutationContext,
    ) -> Result<sid_core::models::CredentialRevocation> {
        CoordinodeBackend::revoke_credential(self, id, ctx).await
    }

    async fn delete_credentials_by_profile(
        &self,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::delete_credentials_by_profile(self, profile_id, ctx).await
    }

    async fn ensure_webauthn_user_handle(
        &self,
        profile_id: ProfileId,
        rp_id: &str,
        candidate: sid_core::models::WebAuthnUserHandle,
        ctx: MutationContext,
    ) -> Result<sid_core::models::WebAuthnUserHandle> {
        CoordinodeBackend::ensure_webauthn_user_handle(self, profile_id, rp_id, candidate, ctx)
            .await
    }

    async fn get_profile_by_webauthn_user_handle(
        &self,
        rp_id: &str,
        handle: sid_core::models::WebAuthnUserHandle,
    ) -> Result<Option<ProfileId>> {
        CoordinodeBackend::get_profile_by_webauthn_user_handle(self, rp_id, handle).await
    }
}

#[async_trait]
impl PrincipalStore for CoordinodeBackend {
    type Owner = ProfileId;

    async fn resolve_sign_in_principal(
        &self,
        principal_type: PrincipalType,
        value: &str,
        key_revision: Option<i64>,
    ) -> Result<Option<ProfileId>> {
        sid_plugin::principal_store::resolve_profile_principal(
            self,
            principal_type,
            value,
            key_revision,
        )
        .await
    }
}

#[async_trait]
impl SignInHistoryStore for CoordinodeBackend {
    type Owner = ProfileId;

    async fn get_most_recent_session_ip(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<(std::net::IpAddr, Timestamp)>> {
        CoordinodeBackend::get_most_recent_session_ip(self, profile_id).await
    }

    async fn has_recent_session_from_ip(
        &self,
        profile_id: ProfileId,
        ip: std::net::IpAddr,
        window: std::time::Duration,
    ) -> Result<bool> {
        CoordinodeBackend::has_recent_session_from_ip(self, profile_id, ip, window).await
    }

    async fn has_recent_session_from_device(
        &self,
        profile_id: ProfileId,
        device_id: Uuid,
        window: std::time::Duration,
    ) -> Result<bool> {
        CoordinodeBackend::has_recent_session_from_device(self, profile_id, device_id, window).await
    }

    async fn record_login_location(
        &self,
        profile_id: ProfileId,
        country: &str,
        designated_threshold: u32,
    ) -> Result<()> {
        CoordinodeBackend::record_login_location(self, profile_id, country, designated_threshold)
            .await
    }

    async fn get_designated_countries(&self, profile_id: ProfileId) -> Result<Vec<String>> {
        CoordinodeBackend::get_designated_countries(self, profile_id).await
    }

    async fn export_login_locations(&self) -> Result<Vec<(ProfileId, sid_plugin::LoginLocation)>> {
        CoordinodeBackend::export_login_locations(self).await
    }

    async fn import_login_location(
        &self,
        owner: ProfileId,
        location: &sid_plugin::LoginLocation,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_login_location(self, owner, location, ctx).await
    }
}

#[async_trait]
impl StorageBackend for CoordinodeBackend {
    fn name(&self) -> &'static str {
        "coordinode"
    }

    // === PROFILES ===

    async fn get_profile(&self, id: ProfileId) -> Result<Option<Profile>> {
        CoordinodeBackend::get_profile(self, id).await
    }

    async fn profiles_by_ids(&self, ids: &[ProfileId]) -> Result<Vec<Profile>> {
        CoordinodeBackend::profiles_by_ids(self, ids).await
    }

    async fn get_profile_with_primary_contacts(
        &self,
        id: ProfileId,
    ) -> Result<Option<sid_plugin::storage::ProfileContacts>> {
        CoordinodeBackend::get_profile_with_primary_contacts(self, id).await
    }

    async fn get_profile_by_username(&self, username: &str) -> Result<Option<Profile>> {
        CoordinodeBackend::get_profile_by_username(self, username).await
    }

    async fn get_profile_by_email(&self, email: &str) -> Result<Option<Profile>> {
        CoordinodeBackend::get_profile_by_email(self, email).await
    }

    async fn create_profile(&self, profile: &Profile, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_profile(self, profile, ctx).await
    }

    async fn update_profile(&self, profile: &Profile, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::update_profile(self, profile, ctx).await
    }

    async fn delete_profile(&self, id: ProfileId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_profile(self, id, ctx).await
    }

    async fn register_profile(
        &self,
        registration: &NewRegistration,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::register_profile(self, registration, ctx).await
    }

    async fn write_directory_user(
        &self,
        write: &DirectoryUserWrite,
        ctx: MutationContext,
    ) -> Result<Vec<Session>> {
        CoordinodeBackend::write_directory_user(self, write, ctx).await
    }

    async fn find_directory_user(
        &self,
        id: sid_core::models::DirectoryUserId,
    ) -> Result<Option<sid_core::models::DirectoryResource>> {
        CoordinodeBackend::find_directory_user(self, id).await
    }

    async fn directory_users_of(
        &self,
        profiles: &[ProfileId],
    ) -> Result<Vec<sid_core::models::DirectoryResource>> {
        CoordinodeBackend::directory_users_of(self, profiles).await
    }

    async fn export_directory_users(&self) -> Result<Vec<sid_core::models::DirectoryResource>> {
        CoordinodeBackend::export_directory_users(self).await
    }

    async fn import_directory_users(
        &self,
        profile_id: ProfileId,
        resources: &[sid_core::models::DirectoryResource],
        sources: &[sid_core::models::DirectorySource],
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::import_directory_users(self, profile_id, resources, sources, ctx).await
    }

    async fn directory_sources(
        &self,
        connector: Option<sid_core::models::ProvisioningConnectorId>,
        resources: &[sid_core::models::DirectoryUserId],
    ) -> Result<Vec<sid_core::models::DirectorySource>> {
        CoordinodeBackend::directory_sources(self, connector, resources).await
    }

    async fn find_directory_source(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        external_id: &str,
    ) -> Result<Option<sid_core::models::DirectorySource>> {
        CoordinodeBackend::find_directory_source(self, connector, external_id).await
    }

    async fn export_directory_sources(&self) -> Result<Vec<sid_core::models::DirectorySource>> {
        CoordinodeBackend::export_directory_sources(self).await
    }

    async fn set_directory_rights(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        revision: i64,
        rights: sid_core::models::DirectoryRights,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_directory_rights(self, connector, revision, rights, ctx).await
    }

    async fn manage_directory_user(
        &self,
        connector: sid_core::models::ProvisioningConnectorId,
        revision: i64,
        resource: sid_core::models::DirectoryUserId,
        rights: sid_core::models::DirectoryRights,
        ctx: MutationContext,
    ) -> Result<sid_core::models::ManagementOutcome> {
        CoordinodeBackend::manage_directory_user(self, connector, revision, resource, rights, ctx)
            .await
    }

    async fn write_directory_group(
        &self,
        write: &DirectoryGroupWrite,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::write_directory_group(self, write, ctx).await
    }

    // === CONTACTS ===

    async fn get_profile_phone(&self, id: ProfilePhoneId) -> Result<Option<ProfilePhone>> {
        CoordinodeBackend::get_profile_phone(self, id).await
    }

    async fn list_profile_phones(&self, profile_id: ProfileId) -> Result<Vec<ProfilePhone>> {
        CoordinodeBackend::list_profile_phones(self, profile_id).await
    }

    async fn get_primary_profile_phone(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<ProfilePhone>> {
        CoordinodeBackend::get_primary_profile_phone(self, profile_id).await
    }

    async fn primary_profile_phones(&self, profile_ids: &[ProfileId]) -> Result<Vec<ProfilePhone>> {
        CoordinodeBackend::primary_profile_phones(self, profile_ids).await
    }

    async fn create_profile_phone(&self, phone: &ProfilePhone, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_profile_phone(self, phone, ctx).await
    }

    async fn update_profile_phone_settings(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        settings: &PhoneSettings,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_profile_phone_settings(self, profile_id, id, settings, at, ctx)
            .await
    }

    async fn set_primary_profile_phone(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_primary_profile_phone(self, profile_id, id, at, ctx).await
    }

    async fn delete_profile_phone(&self, id: ProfilePhoneId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_profile_phone(self, id, ctx).await
    }

    async fn get_profile_email(&self, id: ProfileEmailId) -> Result<Option<ProfileEmail>> {
        CoordinodeBackend::get_profile_email(self, id).await
    }

    async fn list_profile_emails(&self, profile_id: ProfileId) -> Result<Vec<ProfileEmail>> {
        CoordinodeBackend::list_profile_emails(self, profile_id).await
    }

    async fn get_primary_profile_email(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<ProfileEmail>> {
        CoordinodeBackend::get_primary_profile_email(self, profile_id).await
    }

    async fn primary_profile_emails(&self, profile_ids: &[ProfileId]) -> Result<Vec<ProfileEmail>> {
        CoordinodeBackend::primary_profile_emails(self, profile_ids).await
    }

    async fn create_profile_email(&self, email: &ProfileEmail, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_profile_email(self, email, ctx).await
    }

    async fn update_profile_email_settings(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        settings: &EmailSettings,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_profile_email_settings(self, profile_id, id, settings, at, ctx)
            .await
    }

    async fn confirm_profile_email_by_code(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        address: &str,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::confirm_profile_email_by_code(self, profile_id, id, address, at, ctx)
            .await
    }

    async fn set_primary_profile_email(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_primary_profile_email(self, profile_id, id, at, ctx).await
    }

    async fn delete_profile_email(&self, id: ProfileEmailId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_profile_email(self, id, ctx).await
    }

    // === PRINCIPALS ===

    async fn get_principal(&self, id: PrincipalId) -> Result<Option<Principal>> {
        CoordinodeBackend::get_principal(self, id).await
    }

    async fn get_principals_by_profile(&self, profile_id: ProfileId) -> Result<Vec<Principal>> {
        CoordinodeBackend::get_principals_by_profile(self, profile_id).await
    }

    async fn principals_of_profiles(&self, profile_ids: &[ProfileId]) -> Result<Vec<Principal>> {
        CoordinodeBackend::principals_of_profiles(self, profile_ids).await
    }

    async fn get_profile_by_principal(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> Result<Option<Profile>> {
        CoordinodeBackend::get_profile_by_principal(self, principal_type, value).await
    }

    async fn save_principal(&self, principal: &Principal, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::save_principal(self, principal, ctx).await
    }

    async fn unbind_principal(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::unbind_principal(self, principal_id, profile_id, ctx).await
    }

    async fn issued_subject_owner(&self, subject: uuid::Uuid) -> Result<Option<ProfileId>> {
        self.read(move |tx| super::profile::subject_owner(tx, subject))
            .await
    }

    async fn count_active_principal_bindings(&self, principal_id: PrincipalId) -> Result<i64> {
        CoordinodeBackend::count_active_principal_bindings(self, principal_id).await
    }

    async fn get_principal_bindings(
        &self,
        principal_id: PrincipalId,
    ) -> Result<Vec<PrincipalBinding>> {
        CoordinodeBackend::get_principal_bindings(self, principal_id).await
    }

    async fn get_principal_by_value(
        &self,
        principal_type: PrincipalType,
        value: &str,
    ) -> Result<Option<PrincipalEntity>> {
        CoordinodeBackend::get_principal_by_value(self, principal_type, value).await
    }

    async fn expire_principal_verifications(&self, ctx: MutationContext) -> Result<i64> {
        CoordinodeBackend::expire_principal_verifications(self, ctx).await
    }

    async fn reconcile_email_key(
        &self,
        principal_id: PrincipalId,
        profile_id: ProfileId,
        contact: &ProfileEmail,
        reason: &str,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::reconcile_email_key(self, principal_id, profile_id, contact, reason, ctx)
            .await
    }

    // === CONSENTS ===

    async fn revoke_consents_by_profile(
        &self,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::revoke_consents_by_profile(self, profile_id, ctx).await
    }

    async fn create_consent(&self, consent: &ConsentRecord, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_consent(self, consent, ctx).await
    }

    async fn change_claim_grant(
        &self,
        id: ConsentId,
        claim_name: &str,
        decision: sid_core::models::consent::ClaimDecision,
        ctx: MutationContext,
    ) -> Result<sid_core::models::consent::ClaimGrantChange> {
        CoordinodeBackend::change_claim_grant(self, id, claim_name, decision, ctx).await
    }

    async fn deliver_subscribed(
        &self,
        held: &ConsentRecord,
        updates: &[sid_core::models::consent::DisclosureUpdate],
        ctx: MutationContext,
    ) -> Result<Option<ConsentRecord>> {
        CoordinodeBackend::deliver_subscribed(self, held, updates, ctx).await
    }

    async fn get_consent(&self, id: ConsentId) -> Result<Option<ConsentRecord>> {
        CoordinodeBackend::get_consent(self, id).await
    }

    async fn get_consent_by_client(
        &self,
        profile_id: ProfileId,
        client_id: &str,
    ) -> Result<Option<ConsentRecord>> {
        CoordinodeBackend::get_consent_by_client(self, profile_id, client_id).await
    }

    async fn list_consents_by_profile(&self, profile_id: ProfileId) -> Result<Vec<ConsentRecord>> {
        CoordinodeBackend::list_consents_by_profile(self, profile_id).await
    }

    async fn delete_consent(&self, id: ConsentId, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::delete_consent(self, id, ctx).await
    }

    // === SIGNALS ===

    async fn save_anomaly_event(&self, event: &AnomalyEventRecord) -> Result<()> {
        CoordinodeBackend::save_anomaly_event(self, event).await
    }

    async fn list_anomaly_events(
        &self,
        rule_id: Option<&str>,
        limit: i32,
        offset: i32,
    ) -> Result<Vec<AnomalyEventRecord>> {
        CoordinodeBackend::list_anomaly_events(self, rule_id, limit, offset).await
    }

    async fn record_ip_reputation_event(&self, ip: &str, success: bool) -> Result<()> {
        CoordinodeBackend::record_ip_reputation_event(self, ip, success).await
    }

    async fn get_ip_reputation_score(&self, ip: &str) -> Result<Option<f32>> {
        CoordinodeBackend::get_ip_reputation_score(self, ip).await
    }

    async fn list_suspicious_ips(&self, min_score: f32, limit: i64) -> Result<Vec<(String, f32)>> {
        CoordinodeBackend::list_suspicious_ips(self, min_score, limit).await
    }

    async fn decay_ip_reputation(&self, older_than: std::time::Duration) -> Result<u64> {
        CoordinodeBackend::decay_ip_reputation(self, older_than).await
    }

    async fn add_ip_allowlist_entry(
        &self,
        cidr: &str,
        description: &str,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::add_ip_allowlist_entry(self, cidr, description, ctx).await
    }

    async fn remove_ip_allowlist_entry(&self, cidr: &str, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::remove_ip_allowlist_entry(self, cidr, ctx).await
    }

    async fn list_ip_allowlist_entries(&self) -> Result<Vec<(String, String, Timestamp)>> {
        CoordinodeBackend::list_ip_allowlist_entries(self).await
    }

    async fn import_ip_allowlist_entry(
        &self,
        cidr: &str,
        description: &str,
        created_at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_ip_allowlist_entry(self, cidr, description, created_at, ctx).await
    }

    async fn import_anomaly_event(
        &self,
        event: &AnomalyEventRecord,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_anomaly_event(self, event, ctx).await
    }

    async fn export_ip_reputation(&self) -> Result<Vec<sid_core::models::IpReputation>> {
        CoordinodeBackend::export_ip_reputation(self).await
    }

    async fn import_ip_reputation(
        &self,
        reputation: &sid_core::models::IpReputation,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_ip_reputation(self, reputation, ctx).await
    }

    // === SESSIONS ===

    async fn create_session(&self, session: &Session, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_session(self, session, ctx).await
    }

    async fn record_session_authentication(
        &self,
        id: SessionId,
        expected: &SessionAuthentication,
        new: &SessionAuthentication,
        browser: Option<&sid_core::models::BrowserRotation>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::record_session_authentication(self, id, expected, new, browser, ctx)
            .await
    }

    async fn delete_sessions_by_profile(
        &self,
        profile_id: ProfileId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>> {
        CoordinodeBackend::delete_sessions_by_profile(self, profile_id, end, ctx).await
    }

    async fn list_active_sessions(
        &self,
        filter: &sid_core::models::SessionFilter,
        now: jiff::Timestamp,
    ) -> Result<Vec<Session>> {
        CoordinodeBackend::list_active_sessions(self, filter, now).await
    }

    async fn session_activity(
        &self,
        since: jiff::Timestamp,
        now: jiff::Timestamp,
    ) -> Result<Vec<(jiff::Timestamp, jiff::Timestamp)>> {
        CoordinodeBackend::session_activity(self, since, now).await
    }

    async fn export_session_intervals(&self) -> Result<Vec<sid_core::models::SessionInterval>> {
        CoordinodeBackend::export_session_intervals(self).await
    }

    async fn import_session_intervals(
        &self,
        intervals: &[sid_core::models::SessionInterval],
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::import_session_intervals(self, intervals, ctx).await
    }

    async fn prune_session_intervals(
        &self,
        before: jiff::Timestamp,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::prune_session_intervals(self, before, ctx).await
    }

    async fn delete_sessions_by_client(
        &self,
        client_id: &str,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>> {
        CoordinodeBackend::delete_sessions_by_client(self, Some(client_id.to_owned()), end, ctx)
            .await
    }

    async fn delete_all_sessions(
        &self,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>> {
        CoordinodeBackend::delete_sessions_by_client(self, None, end, ctx).await
    }

    async fn revoke_profile(
        &self,
        profile: &Profile,
        end: &SessionEnd,
        revoked_by: &str,
        ctx: MutationContext,
    ) -> Result<Option<sid_core::models::ProfileRevocation>> {
        CoordinodeBackend::revoke_profile(self, profile, end, revoked_by, ctx).await
    }

    // === PROJECTS ===

    async fn get_project(&self, id: ProjectId) -> Result<Option<Project>> {
        CoordinodeBackend::get_project(self, id).await
    }

    async fn create_project(&self, project: &Project, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_project(self, project, ctx).await
    }

    async fn update_project(
        &self,
        id: ProjectId,
        change: &ProjectChange,
        ctx: MutationContext,
    ) -> Result<Option<Project>> {
        CoordinodeBackend::update_project(self, id, change, ctx).await
    }

    async fn delete_project(&self, id: ProjectId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_project(self, id, ctx).await
    }

    async fn list_projects(&self, offset: u64, limit: u64) -> Result<Vec<Project>> {
        CoordinodeBackend::list_projects(self, offset, limit).await
    }

    async fn count_projects(&self) -> Result<u64> {
        CoordinodeBackend::count_projects(self).await
    }

    async fn list_oauth2_clients_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<OAuth2Client>> {
        CoordinodeBackend::list_oauth2_clients(self, Some(project_id), offset, limit).await
    }

    async fn ensure_system_project(&self, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::ensure_system_project(self, ctx).await
    }

    // === CLIENTS AND APPLICATIONS ===

    async fn update_oauth2_client(
        &self,
        client: &OAuth2Client,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_oauth2_client(self, client, ctx).await
    }

    async fn update_client_ending_own_operation(
        &self,
        client: &OAuth2Client,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_client_ending_own_operation(self, client, ctx).await
    }

    async fn create_oauth2_client(
        &self,
        client: &OAuth2Client,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_oauth2_client(self, client, ctx).await
    }

    async fn delete_oauth2_client(&self, client_id: &str, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_oauth2_client(self, client_id, ctx).await
    }

    async fn list_oauth2_clients(&self, offset: u64, limit: u64) -> Result<Vec<OAuth2Client>> {
        CoordinodeBackend::list_oauth2_clients(self, None, offset, limit).await
    }

    async fn oauth2_client_names_of(
        &self,
        orgs: &[sid_core::models::OrgId],
    ) -> Result<Vec<(sid_core::models::OrgId, String)>> {
        CoordinodeBackend::oauth2_client_names_of(self, orgs.to_vec()).await
    }

    async fn oauth2_client_of_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> Result<Option<OAuth2Client>> {
        CoordinodeBackend::oauth2_client_of_application(self, id).await
    }

    async fn create_application(
        &self,
        app: &sid_core::models::Application,
        client: Option<&OAuth2Client>,
        resource: Option<&ProtectedResource>,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_application(self, app, client, resource, ctx).await
    }

    async fn system_application(
        &self,
        kind: sid_core::models::SystemIntegration,
    ) -> Result<Option<sid_core::models::Application>> {
        CoordinodeBackend::system_application(self, kind).await
    }

    async fn active_application_pages(&self) -> Result<Vec<sid_core::models::ApplicationPages>> {
        CoordinodeBackend::active_application_pages(self).await
    }

    async fn list_applications_by_project(
        &self,
        project_id: ProjectId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<sid_core::models::Application>> {
        CoordinodeBackend::list_applications_by_project(self, project_id, offset, limit).await
    }

    async fn update_application(
        &self,
        app: &sid_core::models::Application,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_application(self, app, ctx).await
    }

    async fn delete_application(
        &self,
        id: sid_core::models::ApplicationId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Option<Vec<Session>>> {
        CoordinodeBackend::delete_application(self, id, end, ctx).await
    }

    async fn create_protected_resource(
        &self,
        resource: &ProtectedResource,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_protected_resource(self, resource, ctx).await
    }

    async fn protected_resource_of_application(
        &self,
        id: sid_core::models::ApplicationId,
    ) -> Result<Option<ProtectedResource>> {
        CoordinodeBackend::protected_resource_of_application(self, id).await
    }

    async fn list_protected_resources(
        &self,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<ProtectedResource>> {
        CoordinodeBackend::list_protected_resources(self, offset, limit).await
    }

    async fn import_protected_resource(
        &self,
        resource: &ProtectedResource,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_protected_resource(self, resource, ctx).await
    }

    async fn set_resource_access(
        &self,
        access: &ResourceAccess,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::set_resource_access(self, access, ctx).await
    }

    async fn replace_resource_access_scopes(
        &self,
        client_id: &str,
        resource: ResourceId,
        expected: &[String],
        scopes: &[String],
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::replace_resource_access_scopes(
            self, client_id, resource, expected, scopes, ctx,
        )
        .await
    }

    async fn remove_resource_access(
        &self,
        client_id: &str,
        resource: ResourceId,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::remove_resource_access(self, client_id, resource, ctx).await
    }

    async fn list_resource_access_by_client(&self, client_id: &str) -> Result<Vec<ResourceAccess>> {
        CoordinodeBackend::list_resource_access(
            self,
            "client_id",
            coordinode_core::graph::types::Value::String(client_id.to_owned()),
            "resource_id",
        )
        .await
    }

    async fn list_resource_access_by_resource(
        &self,
        resource: ResourceId,
    ) -> Result<Vec<ResourceAccess>> {
        CoordinodeBackend::list_resource_access(
            self,
            "resource_id",
            super::uuid(resource.as_uuid()),
            "client_id",
        )
        .await
    }

    // === ADMIN QUERIES ===

    async fn list_profiles(&self, offset: u64, limit: u64) -> Result<Vec<Profile>> {
        CoordinodeBackend::list_profiles(self, offset, limit).await
    }

    async fn count_profiles(&self) -> Result<u64> {
        CoordinodeBackend::count_profiles(self).await
    }

    async fn site_counts(&self, now: Timestamp) -> Result<sid_core::models::SiteCounts> {
        CoordinodeBackend::site_counts(self, now).await
    }

    async fn query_directory(
        &self,
        query: &sid_core::models::DirectoryQuery,
    ) -> Result<sid_core::models::DirectoryPage> {
        CoordinodeBackend::query_directory(self, query).await
    }

    async fn list_profiles_with_status(
        &self,
        status: sid_core::models::ProfileStatus,
    ) -> Result<Vec<Profile>> {
        CoordinodeBackend::list_profiles_with_status(self, status).await
    }

    async fn list_profiles_with_pending_migration(&self) -> Result<Vec<Profile>> {
        CoordinodeBackend::list_profiles_with_pending_migration(self).await
    }

    async fn end_legacy_migration(&self, profile: &Profile, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::end_legacy_migration(self, profile, ctx).await
    }

    async fn export_password_history(
        &self,
        owner: ProfileId,
    ) -> Result<Option<sid_core::models::HistoryArchive>> {
        CoordinodeBackend::export_password_history(self, owner).await
    }

    async fn import_password_history(
        &self,
        archive: &sid_core::models::HistoryArchive,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_password_history(self, archive, ctx).await
    }

    // === TOKENS ===

    async fn create_refresh_token(&self, token: &RefreshToken, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_refresh_token(self, token, ctx).await
    }

    async fn create_initial_access_token(
        &self,
        token: &InitialAccessToken,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_initial_access_token(self, token, ctx).await
    }

    async fn register_dynamic_client(
        &self,
        app: &sid_core::models::Application,
        client: &OAuth2Client,
        iat: InitialAccessTokenId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::register_dynamic_client(self, app, client, iat, ctx).await
    }

    async fn list_key_versions(&self) -> Result<Vec<sid_keys::KeyVersionParams>> {
        CoordinodeBackend::list_key_versions(self).await
    }

    async fn insert_key_version(
        &self,
        params: &sid_keys::KeyVersionParams,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::insert_key_version(self, params, ctx).await
    }

    // === INSTALLATION ===

    async fn admin_exists(&self) -> Result<bool> {
        CoordinodeBackend::admin_exists(self).await
    }

    async fn bootstrap_policy(&self) -> Result<sid_core::models::BootstrapPolicy> {
        CoordinodeBackend::bootstrap_policy(self).await
    }

    async fn adopt_central_management(
        &self,
        ctx: MutationContext,
    ) -> Result<sid_core::models::CentralAdoption> {
        CoordinodeBackend::adopt_central_management(self, ctx).await
    }

    async fn enrollment_policy(&self) -> Result<Option<sid_core::models::EnrollmentPolicy>> {
        CoordinodeBackend::enrollment_policy(self).await
    }

    async fn enrollment_policy_revision(&self) -> Result<u64> {
        CoordinodeBackend::enrollment_policy_revision(self).await
    }

    async fn set_enrollment_policy(
        &self,
        policy: &sid_core::models::EnrollmentPolicy,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::set_enrollment_policy(self, policy, ctx).await
    }

    async fn web_settings(&self) -> Result<Option<sid_core::models::WebSettings>> {
        CoordinodeBackend::web_settings(self).await
    }

    async fn set_web_settings(
        &self,
        settings: &sid_core::models::WebSettings,
        expected: Option<&sid_core::models::WebSettings>,
        end_browser: Option<&sid_core::models::SessionEnd>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_web_settings(self, settings, expected, end_browser, ctx).await
    }

    async fn maintenance_state(&self) -> Result<sid_core::models::MaintenanceState> {
        CoordinodeBackend::maintenance_state(self).await
    }

    async fn maintenance_holding(&self) -> Result<sid_core::models::MaintenanceHolding> {
        CoordinodeBackend::maintenance_holding(self).await
    }

    async fn set_maintenance_state(
        &self,
        level: sid_core::models::MaintenanceLevel,
        expected_revision: u64,
        holder: Option<&str>,
        ctx: MutationContext,
    ) -> Result<sid_core::models::MaintenanceTransition> {
        CoordinodeBackend::set_maintenance_state(self, level, expected_revision, holder, ctx).await
    }

    async fn login_settings(&self) -> Result<Option<sid_core::models::LoginSettings>> {
        CoordinodeBackend::login_settings(self).await
    }

    async fn set_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        expected: Option<&sid_core::models::LoginSettings>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_login_settings(self, settings, expected, ctx).await
    }

    async fn import_login_settings(
        &self,
        settings: &sid_core::models::LoginSettings,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_login_settings(self, settings, ctx).await
    }

    async fn site_enrollment(&self) -> Result<Option<sid_core::models::SiteEnrollment>> {
        CoordinodeBackend::site_enrollment(self).await
    }

    async fn set_site_enrollment(
        &self,
        enrollment: &sid_core::models::SiteEnrollment,
        expected: Option<&sid_core::models::SiteEnrollment>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_site_enrollment(self, enrollment, expected, ctx).await
    }

    async fn admitted_disclosure(
        &self,
        profile: ProfileId,
    ) -> Result<Option<sid_core::models::admitted_disclosure::AdmittedDisclosure>> {
        CoordinodeBackend::admitted_disclosure(self, profile).await
    }

    async fn set_admitted_disclosure(
        &self,
        disclosure: &sid_core::models::admitted_disclosure::AdmittedDisclosure,
        expected: Option<&sid_core::models::admitted_disclosure::AdmittedDisclosure>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_admitted_disclosure(self, disclosure, expected, ctx).await
    }

    async fn export_login_policy_epoch(&self) -> Result<Option<i64>> {
        CoordinodeBackend::login_policy_epoch(self).await
    }

    async fn import_login_policy_epoch(&self, epoch: i64, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::import_login_policy_epoch(self, epoch, ctx).await
    }

    async fn administrative_work(&self) -> Result<Option<sid_core::models::AdministrativeWork>> {
        CoordinodeBackend::administrative_work(self).await
    }

    async fn prepare_administrative_work(
        &self,
        candidate: &sid_core::models::Profile,
        ctx: MutationContext,
    ) -> Result<ProfileId> {
        CoordinodeBackend::prepare_administrative_work(self, candidate, ctx).await
    }

    async fn create_installation_work(
        &self,
        candidate: &sid_core::models::Profile,
        holder: ProfileId,
        ctx: MutationContext,
    ) -> Result<sid_core::models::AdministrativeWork> {
        CoordinodeBackend::create_installation_work(self, candidate, holder, ctx).await
    }

    async fn import_administrative_work(
        &self,
        work: sid_core::models::AdministrativeWork,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_administrative_work(self, work, ctx).await
    }

    async fn instance_organization(&self) -> Result<Option<sid_core::models::Organization>> {
        CoordinodeBackend::instance_organization(self).await
    }

    async fn insert_instance_organization(
        &self,
        org: &sid_core::models::Organization,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::insert_instance_organization(self, org, ctx).await
    }

    async fn insert_organization_reference(
        &self,
        org: &sid_core::models::OrganizationReference,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::insert_organization_reference(self, *org, ctx).await
    }

    async fn organization_references(
        &self,
    ) -> Result<Vec<sid_core::models::OrganizationReference>> {
        CoordinodeBackend::organization_references(self).await
    }

    async fn assign_unowned_clients(
        &self,
        org_id: sid_core::models::OrgId,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::assign_unowned_clients(self, org_id, ctx).await
    }

    // === SERVICE BINDINGS ===

    async fn service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
        ctx: MutationContext,
    ) -> Result<sid_core::models::ServiceBinding> {
        CoordinodeBackend::service_binding(self, profile_id, scope, ctx).await
    }

    async fn service_binding_by_id(
        &self,
        id: sid_core::models::BindingId,
    ) -> Result<Option<sid_core::models::ServiceBinding>> {
        CoordinodeBackend::service_binding_by_id(self, id).await
    }

    async fn list_service_bindings(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<sid_core::models::ServiceBinding>> {
        CoordinodeBackend::list_service_bindings(self, profile_id).await
    }

    async fn import_service_binding(
        &self,
        binding: &sid_core::models::ServiceBinding,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_service_binding(self, binding, ctx).await
    }

    async fn find_service_binding(
        &self,
        profile_id: ProfileId,
        scope: &sid_core::models::BindingScope,
    ) -> Result<Option<sid_core::models::ServiceBinding>> {
        CoordinodeBackend::find_service_binding(self, profile_id, scope).await
    }

    async fn list_credentials_by_type(
        &self,
        credential_type: CredentialType,
        after: Option<CredentialId>,
        limit: u32,
    ) -> Result<Vec<Credential>> {
        CoordinodeBackend::list_credentials_by_type(self, credential_type, after, limit).await
    }

    async fn get_initial_access_token(
        &self,
        id: InitialAccessTokenId,
    ) -> Result<Option<InitialAccessToken>> {
        CoordinodeBackend::get_initial_access_token(self, id).await
    }

    async fn get_initial_access_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<InitialAccessToken>> {
        CoordinodeBackend::get_initial_access_token_by_hash(self, token_hash).await
    }

    async fn list_initial_access_tokens_by_project(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<InitialAccessToken>> {
        CoordinodeBackend::list_initial_access_tokens_by_project(self, project_id).await
    }

    async fn revoke_initial_access_token(
        &self,
        id: InitialAccessTokenId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::revoke_initial_access_token(self, id, ctx).await
    }

    // === ROLES ===

    async fn get_role(&self, id: RoleId) -> Result<Option<Role>> {
        CoordinodeBackend::get_role(self, id).await
    }

    async fn get_roles(&self, ids: &[RoleId]) -> Result<Vec<Role>> {
        CoordinodeBackend::get_roles(self, ids).await
    }

    async fn get_role_by_name(&self, project_id: ProjectId, name: &str) -> Result<Option<Role>> {
        CoordinodeBackend::get_role_by_name(self, project_id, name).await
    }

    async fn create_role(&self, role: &Role, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_role(self, role, ctx).await
    }

    async fn update_role(&self, role: &Role, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::update_role(self, role, ctx).await
    }

    async fn update_role_fenced(
        &self,
        role: &Role,
        fence: &sid_core::models::RoleEditFence,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_role_fenced(self, role, fence, ctx).await
    }

    async fn delete_role(&self, id: RoleId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_role(self, id, ctx).await
    }

    async fn list_roles(&self, project_id: ProjectId) -> Result<Vec<Role>> {
        CoordinodeBackend::list_roles(self, project_id).await
    }

    // === GROUPS ===

    async fn get_group(&self, id: GroupId) -> Result<Option<Group>> {
        CoordinodeBackend::get_group(self, id).await
    }

    async fn create_group(&self, group: &Group, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_group(self, group, ctx).await
    }

    async fn set_group_description(
        &self,
        id: GroupId,
        description: Option<&str>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_group_description(self, id, description, ctx).await
    }

    async fn delete_group(&self, id: GroupId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_group(self, id, ctx).await
    }

    async fn list_groups(&self, project_id: ProjectId) -> Result<Vec<Group>> {
        CoordinodeBackend::list_groups(self, project_id).await
    }

    async fn add_to_group(&self, member: &GroupMember, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::add_to_group(self, member, ctx).await
    }

    async fn remove_from_group(
        &self,
        group_id: GroupId,
        profile_id: ProfileId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::remove_from_group(self, group_id, profile_id, ctx).await
    }

    async fn list_group_members(&self, group_id: GroupId) -> Result<Vec<GroupMember>> {
        CoordinodeBackend::list_group_members(self, group_id).await
    }

    async fn list_groups_for_profile(&self, profile_id: ProfileId) -> Result<Vec<Group>> {
        CoordinodeBackend::list_groups_for_profile(self, profile_id).await
    }

    async fn list_group_assignments(
        &self,
        of: sid_core::models::AssignmentsOf,
    ) -> Result<Vec<sid_core::models::GroupAssignment>> {
        CoordinodeBackend::list_group_assignments(self, of).await
    }

    // === ROLE ASSIGNMENTS ===

    async fn create_role_assignment(
        &self,
        assignment: &RoleAssignment,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_role_assignment(self, assignment, ctx).await
    }

    async fn import_role_assignment(
        &self,
        assignment: &RoleAssignment,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_role_assignment(self, assignment, ctx).await
    }

    async fn delete_role_assignment(
        &self,
        id: RoleAssignmentId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_role_assignment(self, id, ctx).await
    }

    async fn get_role_assignment(&self, id: RoleAssignmentId) -> Result<Option<RoleAssignment>> {
        CoordinodeBackend::get_role_assignment(self, id).await
    }

    async fn create_role_assignment_fenced(
        &self,
        assignment: &RoleAssignment,
        fence: &sid_core::models::AssignmentFence,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_role_assignment_fenced(self, assignment, fence, ctx).await
    }

    async fn delete_role_assignment_fenced(
        &self,
        id: RoleAssignmentId,
        fence: &sid_core::models::AssignmentFence,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::delete_role_assignment_fenced(self, id, fence, ctx).await
    }

    async fn role_assignment_set(
        &self,
        set: &sid_core::models::AssignmentSet,
    ) -> Result<(u64, Vec<RoleAssignment>)> {
        CoordinodeBackend::role_assignment_set(self, set).await
    }

    async fn replace_role_assignments(
        &self,
        change: &sid_core::models::AssignmentSetChange,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::replace_role_assignments(self, change, ctx).await
    }

    async fn list_role_assignments_for_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_role_assignments_for_profile(self, profile_id).await
    }

    async fn list_role_assignments_for_group(
        &self,
        group_id: GroupId,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_role_assignments_for_group(self, group_id).await
    }

    async fn list_role_assignments_held_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_role_assignments_held_by_profile(self, profile_id).await
    }

    async fn list_role_assignments_for_machine_user(
        &self,
        machine_user_id: MachineUserId,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_role_assignments_for_machine_user(self, machine_user_id).await
    }

    async fn list_role_assignments_for_oauth_client(
        &self,
        client_id: &str,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_role_assignments_for_oauth_client(self, client_id).await
    }

    async fn list_role_assignments_for_provisioning_connector(
        &self,
        connector_id: ProvisioningConnectorId,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_role_assignments_for_provisioning_connector(self, connector_id)
            .await
    }

    async fn list_role_assignments_for_role(&self, role_id: RoleId) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_role_assignments_for_role(self, role_id).await
    }

    async fn role_assignments_of_profiles(
        &self,
        role_id: RoleId,
        profile_ids: &[ProfileId],
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::role_assignments_of_profiles(self, role_id, profile_ids).await
    }

    async fn list_expiring_role_assignments(
        &self,
        within_hours: i64,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::list_expiring_role_assignments(self, within_hours).await
    }

    async fn cleanup_expired_role_assignments(
        &self,
        ctx: MutationContext,
    ) -> Result<Vec<RoleAssignment>> {
        CoordinodeBackend::cleanup_expired_role_assignments(self, ctx).await
    }

    // === CEDAR POLICIES ===

    async fn get_cedar_policy(&self, id: CedarPolicyId) -> Result<Option<CedarPolicy>> {
        CoordinodeBackend::get_cedar_policy(self, id).await
    }

    async fn create_cedar_policy(&self, policy: &CedarPolicy, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_cedar_policy(self, policy, ctx).await
    }

    async fn update_cedar_policy(
        &self,
        policy: &CedarPolicy,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_cedar_policy(self, policy, ctx).await
    }

    async fn delete_cedar_policy(&self, id: CedarPolicyId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_cedar_policy(self, id, ctx).await
    }

    async fn list_cedar_policies(&self, scope: PolicyScope) -> Result<Vec<CedarPolicy>> {
        CoordinodeBackend::list_cedar_policies(self, scope).await
    }

    // === PROFILE METADATA ===

    async fn get_profile_metadata(
        &self,
        profile_id: ProfileId,
        key: &str,
    ) -> Result<Option<ProfileMetadata>> {
        CoordinodeBackend::get_profile_metadata(self, profile_id, key).await
    }

    async fn set_profile_metadata(
        &self,
        metadata: &ProfileMetadata,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::set_profile_metadata(self, metadata, ctx).await
    }

    async fn delete_profile_metadata(
        &self,
        profile_id: ProfileId,
        key: &str,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_profile_metadata(self, profile_id, key, ctx).await
    }

    async fn list_profile_metadata(&self, profile_id: ProfileId) -> Result<Vec<ProfileMetadata>> {
        CoordinodeBackend::list_profile_metadata(self, profile_id).await
    }

    // === DEVICES ===

    async fn create_device(&self, device: &Device, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_device(self, device, ctx).await
    }

    async fn rename_device(
        &self,
        id: DeviceId,
        display_name: Option<&str>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::rename_device(self, id, display_name, ctx).await
    }

    async fn set_device_trust(
        &self,
        id: DeviceId,
        trusted: bool,
        max_trusted: usize,
        ctx: MutationContext,
    ) -> Result<DeviceTrustChange> {
        CoordinodeBackend::set_device_trust(self, id, trusted, max_trusted, ctx).await
    }

    async fn get_device(&self, id: DeviceId) -> Result<Option<Device>> {
        CoordinodeBackend::get_device(self, id).await
    }

    async fn list_devices_by_profile(&self, profile_id: ProfileId) -> Result<Vec<Device>> {
        CoordinodeBackend::list_devices_by_profile(self, profile_id).await
    }

    async fn delete_device(
        &self,
        id: DeviceId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Vec<Session>> {
        CoordinodeBackend::delete_device(self, id, end, ctx).await
    }

    async fn get_device_by_fingerprint(
        &self,
        profile_id: ProfileId,
        fingerprint_hash: &str,
    ) -> Result<Option<Device>> {
        CoordinodeBackend::get_device_by_fingerprint(self, profile_id, fingerprint_hash).await
    }

    async fn commit_device_enrollment(
        &self,
        enrollment: &sid_core::models::DeviceEnrollment,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::commit_device_enrollment(self, enrollment, ctx).await
    }

    async fn import_device_attestation(
        &self,
        attestation: &DeviceAttestation,
        key_thumbprint: &str,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_device_attestation(self, attestation, key_thumbprint, ctx).await
    }

    async fn revoke_device_attestation(
        &self,
        device_id: DeviceId,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::revoke_device_attestation(self, device_id, ctx).await
    }

    async fn get_device_attestation(
        &self,
        id: DeviceAttestationId,
    ) -> Result<Option<DeviceAttestation>> {
        CoordinodeBackend::get_device_attestation(self, id).await
    }

    async fn get_device_attestation_by_device_id(
        &self,
        device_id: DeviceId,
    ) -> Result<Option<DeviceAttestation>> {
        CoordinodeBackend::get_device_attestation_by_device_id(self, device_id).await
    }

    async fn list_device_attestations_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<DeviceAttestation>> {
        CoordinodeBackend::list_device_attestations_by_profile(self, profile_id).await
    }

    async fn delete_device_attestation(
        &self,
        device_id: DeviceId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_device_attestation(self, device_id, ctx).await
    }

    // === DEVICE AUTHORIZATION ===

    async fn create_device_auth_code(
        &self,
        code: &DeviceAuthorizationCode,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_device_auth_code(self, code, ctx).await
    }

    async fn get_device_auth_by_device_code_hash(
        &self,
        device_code_hash: &[u8],
    ) -> Result<Option<DeviceAuthorizationCode>> {
        CoordinodeBackend::get_device_auth_by_device_code_hash(self, device_code_hash).await
    }

    async fn get_device_auth_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorizationCode>> {
        CoordinodeBackend::get_device_auth_by_user_code(self, user_code).await
    }

    async fn decide_device_auth(
        &self,
        id: DeviceAuthCodeId,
        decision: sid_core::models::DeviceAuthDecision,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::decide_device_auth(self, id, decision, ctx).await
    }

    async fn record_device_poll(
        &self,
        id: DeviceAuthCodeId,
        ctx: MutationContext,
    ) -> Result<sid_core::models::DevicePoll> {
        CoordinodeBackend::record_device_poll(self, id, ctx).await
    }

    async fn redeem_device_code(
        &self,
        device_code_hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        ctx: MutationContext,
    ) -> Result<sid_core::models::DeviceCodeRedemption> {
        CoordinodeBackend::redeem_device_code(self, device_code_hash, session, refresh_token, ctx)
            .await
    }

    async fn cleanup_expired_device_auth_codes(&self, ctx: MutationContext) -> Result<u64> {
        CoordinodeBackend::cleanup_expired_device_auth_codes(self, ctx).await
    }

    async fn export_device_auth_codes(&self) -> Result<Vec<DeviceAuthorizationCode>> {
        CoordinodeBackend::export_device_auth_codes(self).await
    }

    // === PROFILE GRANTS ===

    async fn get_profile_grant(&self, id: ProfileGrantId) -> Result<Option<ProfileGrant>> {
        CoordinodeBackend::get_profile_grant(self, id).await
    }

    async fn create_profile_grant(&self, grant: &ProfileGrant, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_profile_grant(self, grant, ctx).await
    }

    async fn delete_profile_grant(&self, id: ProfileGrantId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_profile_grant(self, id, ctx).await
    }

    async fn list_profile_grants_for_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<ProfileGrant>> {
        CoordinodeBackend::list_profile_grants_for_profile(self, profile_id).await
    }

    async fn list_profile_grants_for_project(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<ProfileGrant>> {
        CoordinodeBackend::list_profile_grants_for_project(self, project_id).await
    }

    // === UPSTREAM PROVIDERS ===

    async fn get_upstream_provider(
        &self,
        id: UpstreamProviderId,
    ) -> Result<Option<UpstreamProvider>> {
        CoordinodeBackend::get_upstream_provider(self, id).await
    }

    async fn create_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_upstream_provider(self, provider, ctx).await
    }

    async fn update_upstream_provider(
        &self,
        provider: &UpstreamProvider,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_upstream_provider(self, provider, ctx).await
    }

    async fn delete_upstream_provider(
        &self,
        id: UpstreamProviderId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_upstream_provider(self, id, ctx).await
    }

    async fn list_enabled_upstream_providers(&self) -> Result<Vec<UpstreamProvider>> {
        CoordinodeBackend::list_enabled_upstream_providers(self).await
    }

    async fn list_upstream_providers(&self) -> Result<Vec<UpstreamProvider>> {
        CoordinodeBackend::list_upstream_providers(self).await
    }

    async fn get_upstream_identity_by_provider_subject(
        &self,
        provider_id: UpstreamProviderId,
        upstream_subject: &str,
    ) -> Result<Option<UpstreamIdentity>> {
        CoordinodeBackend::get_upstream_identity_by_provider_subject(
            self,
            provider_id,
            upstream_subject,
        )
        .await
    }

    async fn create_upstream_identity(
        &self,
        identity: &UpstreamIdentity,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_upstream_identity(self, identity, ctx).await
    }

    async fn record_upstream_login(
        &self,
        id: UpstreamIdentityId,
        login: &UpstreamLogin,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::record_upstream_login(self, id, login, ctx).await
    }

    async fn list_upstream_identities_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<UpstreamIdentity>> {
        CoordinodeBackend::list_upstream_identities_by_profile(self, profile_id).await
    }

    async fn delete_upstream_identity(
        &self,
        id: UpstreamIdentityId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_upstream_identity(self, id, ctx).await
    }

    // === PERSONAL ACCESS TOKENS ===

    async fn get_pat(&self, id: PatId) -> Result<Option<PersonalAccessToken>> {
        CoordinodeBackend::get_pat(self, id).await
    }

    async fn get_pat_by_token_hash(&self, token_hash: &str) -> Result<Option<PersonalAccessToken>> {
        CoordinodeBackend::get_pat_by_token_hash(self, token_hash).await
    }

    async fn create_pat(
        &self,
        pat: &PersonalAccessToken,
        active_limit: Option<u64>,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_pat(self, pat, active_limit, ctx).await
    }

    async fn record_pat_use(
        &self,
        id: PatId,
        ip: Option<&str>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::record_pat_use(self, id, ip, ctx).await
    }

    async fn revoke_pat(&self, id: PatId, revoked_by: &str, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::revoke_pat(self, id, revoked_by, ctx).await
    }

    async fn list_pats_by_profile(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<PersonalAccessToken>> {
        CoordinodeBackend::list_pats_by_profile(self, profile_id).await
    }

    async fn list_all_pats(&self) -> Result<Vec<PersonalAccessToken>> {
        CoordinodeBackend::list_all_pats(self).await
    }

    async fn count_active_pats_by_profile(&self, profile_id: ProfileId) -> Result<u64> {
        CoordinodeBackend::count_active_pats_by_profile(self, profile_id).await
    }

    async fn revoke_active_pats_by_profile(
        &self,
        profile_id: ProfileId,
        revoked_by: &str,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::revoke_active_pats_by_profile(self, profile_id, revoked_by, ctx).await
    }

    async fn revoke_unused_pats(&self, days: u32, ctx: MutationContext) -> Result<u64> {
        CoordinodeBackend::revoke_unused_pats(self, days, ctx).await
    }

    // === MACHINE USERS ===

    async fn get_machine_user(&self, id: MachineUserId) -> Result<Option<MachineUser>> {
        CoordinodeBackend::get_machine_user(self, id).await
    }

    async fn get_machine_user_by_client_id(&self, client_id: &str) -> Result<Option<MachineUser>> {
        CoordinodeBackend::get_machine_user_by_client_id(self, client_id).await
    }

    async fn create_machine_user(&self, mu: &MachineUser, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_machine_user(self, mu, ctx).await
    }

    async fn update_machine_user(&self, mu: &MachineUser, ctx: MutationContext) -> Result<bool> {
        CoordinodeBackend::update_machine_user(self, mu, ctx).await
    }

    async fn transition_machine_user(
        &self,
        id: MachineUserId,
        from: MachineUserStatus,
        to: MachineUserStatus,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::transition_machine_user(self, id, from, to, ctx).await
    }

    async fn delete_machine_user(&self, id: MachineUserId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_machine_user(self, id, ctx).await
    }

    async fn list_machine_users_by_project(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<MachineUser>> {
        CoordinodeBackend::list_machine_users_by_project(self, project_id).await
    }

    async fn get_machine_credential_by_kid(
        &self,
        kid: &str,
    ) -> Result<Option<MachineUserCredential>> {
        CoordinodeBackend::get_machine_credential_by_kid(self, kid).await
    }

    async fn add_machine_credential(
        &self,
        cred: &MachineUserCredential,
        active_limit: Option<u64>,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::add_machine_credential(self, cred, active_limit, ctx).await
    }

    async fn rotate_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        old_kid: &str,
        new: &MachineUserCredential,
        grace_until: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::rotate_machine_credential(
            self,
            machine_user_id,
            old_kid,
            new,
            grace_until,
            ctx,
        )
        .await
    }

    async fn revoke_machine_credential(
        &self,
        machine_user_id: MachineUserId,
        kid: &str,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::revoke_machine_credential(self, machine_user_id, kid, ctx).await
    }

    async fn expire_machine_credential(
        &self,
        kid: &str,
        now: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::expire_machine_credential(self, kid, now, ctx).await
    }

    async fn list_machine_credentials_by_user(
        &self,
        id: MachineUserId,
    ) -> Result<Vec<MachineUserCredential>> {
        CoordinodeBackend::list_machine_credentials_by_user(self, id).await
    }

    async fn list_expiring_machine_credentials(
        &self,
        within_days: u32,
    ) -> Result<Vec<MachineUserCredential>> {
        CoordinodeBackend::list_expiring_machine_credentials(self, within_days).await
    }

    // === PROVISIONING CONNECTORS ===

    async fn get_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
    ) -> Result<Option<ProvisioningConnector>> {
        CoordinodeBackend::get_provisioning_connector(self, id).await
    }

    async fn get_provisioning_connector_by_client_id(
        &self,
        client_id: &str,
    ) -> Result<Option<ProvisioningConnector>> {
        CoordinodeBackend::get_provisioning_connector_by_client_id(self, client_id).await
    }

    async fn list_provisioning_connectors(
        &self,
        org_id: OrgId,
    ) -> Result<Vec<ProvisioningConnector>> {
        CoordinodeBackend::list_provisioning_connectors(self, org_id).await
    }

    async fn export_provisioning_connectors(&self) -> Result<Vec<ProvisioningConnector>> {
        CoordinodeBackend::export_provisioning_connectors(self).await
    }

    async fn create_provisioning_connector(
        &self,
        connector: &ProvisioningConnector,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_provisioning_connector(self, connector, ctx).await
    }

    async fn rename_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
        revision: i64,
        display_name: &str,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::rename_provisioning_connector(self, id, revision, display_name, ctx)
            .await
    }

    async fn transition_provisioning_connector(
        &self,
        id: ProvisioningConnectorId,
        from: ConnectorState,
        to: ConnectorState,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::transition_provisioning_connector(self, id, from, to, ctx).await
    }

    async fn add_provisioning_credential(
        &self,
        credential: &ProvisioningCredential,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::add_provisioning_credential(self, credential, ctx).await
    }

    async fn rotate_provisioning_credential(
        &self,
        connector_id: ProvisioningConnectorId,
        old: ProvisioningCredentialId,
        new: &ProvisioningCredential,
        grace_until: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::rotate_provisioning_credential(
            self,
            connector_id,
            old,
            new,
            grace_until,
            ctx,
        )
        .await
    }

    async fn revoke_provisioning_credential(
        &self,
        connector_id: ProvisioningConnectorId,
        id: ProvisioningCredentialId,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::revoke_provisioning_credential(self, connector_id, id, ctx).await
    }

    async fn list_provisioning_credentials(
        &self,
        connector_id: ProvisioningConnectorId,
    ) -> Result<Vec<ProvisioningCredential>> {
        CoordinodeBackend::list_provisioning_credentials(self, connector_id).await
    }

    async fn import_provisioning_credential(
        &self,
        credential: &ProvisioningCredential,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_provisioning_credential(self, credential, ctx).await
    }

    async fn find_provisioning_credential(
        &self,
        verifier: &str,
    ) -> Result<Option<(ProvisioningCredential, ProvisioningConnector)>> {
        CoordinodeBackend::find_provisioning_credential(self, verifier).await
    }

    // === IMPERSONATION GRANTS ===

    async fn save_impersonation_grant(
        &self,
        grant: &ImpersonationGrant,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::save_impersonation_grant(self, grant, ctx).await
    }

    async fn delete_impersonation_grant(
        &self,
        machine_user_id: MachineUserId,
        target_type: &str,
        target: &str,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_impersonation_grant(
            self,
            machine_user_id,
            target_type,
            target,
            ctx,
        )
        .await
    }

    async fn list_impersonation_grants(
        &self,
        machine_user_id: MachineUserId,
    ) -> Result<Vec<ImpersonationGrant>> {
        CoordinodeBackend::list_impersonation_grants(self, machine_user_id).await
    }

    // === QUARANTINE AND CLOSURE ===

    async fn quarantine_principal(
        &self,
        principal_hash: &str,
        principal_type: &str,
        quarantine_until: Timestamp,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::quarantine_principal(
            self,
            principal_hash,
            principal_type,
            quarantine_until,
            ctx,
        )
        .await
    }

    async fn is_principal_quarantined(&self, principal_hash: &str) -> Result<bool> {
        CoordinodeBackend::is_principal_quarantined(self, principal_hash).await
    }

    async fn cleanup_expired_quarantine(&self, ctx: MutationContext) -> Result<u64> {
        CoordinodeBackend::cleanup_expired_quarantine(self, ctx).await
    }

    async fn export_principal_quarantine(
        &self,
    ) -> Result<Vec<sid_core::models::QuarantinedPrincipal>> {
        CoordinodeBackend::export_principal_quarantine(self).await
    }

    async fn import_principal_quarantine(
        &self,
        entry: &sid_core::models::QuarantinedPrincipal,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_principal_quarantine(self, entry, ctx).await
    }

    async fn export_principals(
        &self,
        after: Option<PrincipalId>,
        limit: u32,
    ) -> Result<Vec<sid_core::models::StoredPrincipal>> {
        CoordinodeBackend::export_principals(self, after, limit).await
    }

    async fn export_webauthn_user_handles(
        &self,
        profile_id: ProfileId,
    ) -> Result<Vec<sid_core::models::StoredUserHandle>> {
        CoordinodeBackend::export_webauthn_user_handles(self, profile_id).await
    }

    async fn import_webauthn_user_handle(
        &self,
        handle: &sid_core::models::StoredUserHandle,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_webauthn_user_handle(self, handle, ctx).await
    }

    async fn import_principal(
        &self,
        principal: &sid_core::models::StoredPrincipal,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_principal(self, principal, ctx).await
    }

    async fn email_policy_activation(&self) -> Result<sid_core::models::EmailPolicyActivation> {
        CoordinodeBackend::email_policy_activation(self).await
    }

    async fn import_email_policy_activation(
        &self,
        activation: &sid_core::models::EmailPolicyActivation,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_email_policy_activation(self, activation, ctx).await
    }

    async fn create_closure_request(
        &self,
        req: &ClosureRequest,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_closure_request(self, req, ctx).await
    }

    async fn request_profile_closure(
        &self,
        profile: &Profile,
        req: &ClosureRequest,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::request_profile_closure(self, profile, req, ctx).await
    }

    async fn cancel_profile_closure(
        &self,
        profile: &Profile,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::cancel_profile_closure(self, profile, ctx).await
    }

    async fn get_closure_request(&self, profile_id: ProfileId) -> Result<Option<ClosureRequest>> {
        CoordinodeBackend::get_closure_request(self, profile_id).await
    }

    // === DATA EXPORT ===

    async fn create_export_job(
        &self,
        job: &ExportJob,
        archive: Option<&[u8]>,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_export_job(self, job, archive, ctx).await
    }

    async fn get_export_archive(&self, job_id: Uuid) -> Result<Option<Vec<u8>>> {
        CoordinodeBackend::get_export_archive(self, job_id).await
    }

    async fn acknowledge_export_job(
        &self,
        id: Uuid,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::acknowledge_export_job(self, id, at, ctx).await
    }

    async fn expire_export_job(
        &self,
        id: Uuid,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::expire_export_job(self, id, at, ctx).await
    }

    async fn get_export_job(&self, profile_id: ProfileId) -> Result<Option<ExportJob>> {
        CoordinodeBackend::get_export_job(self, profile_id).await
    }

    async fn get_export_job_by_id(&self, job_id: Uuid) -> Result<Option<ExportJob>> {
        CoordinodeBackend::get_export_job_by_id(self, job_id).await
    }

    // === MAGIC LINKS ===

    async fn create_magic_link_session(
        &self,
        session: &MagicLinkSession,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_magic_link_session(self, session, ctx).await
    }

    async fn get_magic_link_session(&self, id: Uuid) -> Result<Option<MagicLinkSession>> {
        CoordinodeBackend::get_magic_link_session(self, id).await
    }

    async fn consume_magic_link_session(&self, id: Uuid, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::consume_magic_link_session(self, id, ctx).await
    }

    async fn try_consume_magic_link_session(
        &self,
        id: Uuid,
        ctx: MutationContext,
    ) -> Result<Option<MagicLinkSession>> {
        CoordinodeBackend::try_consume_magic_link_session(self, id, ctx).await
    }

    async fn delete_expired_magic_link_sessions(&self, ctx: MutationContext) -> Result<u64> {
        CoordinodeBackend::delete_expired_magic_link_sessions(self, ctx).await
    }

    async fn count_active_magic_links_for_email(&self, email: &str) -> Result<u32> {
        CoordinodeBackend::count_active_magic_links_for_email(self, email).await
    }

    async fn export_magic_link_sessions(&self) -> Result<Vec<MagicLinkSession>> {
        CoordinodeBackend::export_magic_link_sessions(self).await
    }

    // === SCIM OUTBOUND ===

    async fn create_scim_outbound_target(
        &self,
        target: &ScimOutboundTarget,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_scim_outbound_target(self, target, ctx).await
    }

    async fn get_scim_outbound_target(
        &self,
        id: ScimOutboundTargetId,
    ) -> Result<Option<ScimOutboundTarget>> {
        CoordinodeBackend::get_scim_outbound_target(self, id).await
    }

    async fn list_scim_outbound_targets(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<ScimOutboundTarget>> {
        CoordinodeBackend::list_scim_outbound_targets(self, project_id).await
    }

    async fn delete_scim_outbound_target(
        &self,
        id: ScimOutboundTargetId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_scim_outbound_target(self, id, ctx).await
    }

    async fn create_scim_outbound_record(
        &self,
        record: &ScimOutboundRecord,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_scim_outbound_record(self, record, ctx).await
    }

    async fn record_scim_outbound_sync(
        &self,
        record: &ScimOutboundRecord,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::record_scim_outbound_sync(self, record, ctx).await
    }

    async fn record_scim_outbound_dead_letter(
        &self,
        entry: &OutboundDlqEntry,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::record_scim_outbound_dead_letter(self, entry, ctx).await
    }

    async fn get_scim_outbound_record(
        &self,
        target_id: ScimOutboundTargetId,
        sid_entity_id: Uuid,
        entity_type: OutboundEntityType,
    ) -> Result<Option<ScimOutboundRecord>> {
        CoordinodeBackend::get_scim_outbound_record(self, target_id, sid_entity_id, entity_type)
            .await
    }

    async fn list_scim_outbound_records(
        &self,
        target_id: ScimOutboundTargetId,
    ) -> Result<Vec<ScimOutboundRecord>> {
        CoordinodeBackend::list_scim_outbound_records(self, target_id).await
    }

    async fn create_outbound_dlq_entry(
        &self,
        entry: &OutboundDlqEntry,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_outbound_dlq_entry(self, entry, ctx).await
    }

    async fn list_outbound_dlq_entries(
        &self,
        target_id: ScimOutboundTargetId,
    ) -> Result<Vec<OutboundDlqEntry>> {
        CoordinodeBackend::list_outbound_dlq_entries(self, target_id).await
    }

    async fn delete_outbound_dlq_entry(&self, id: Uuid, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::delete_outbound_dlq_entry(self, id, ctx).await
    }

    // === FLOWS ===

    async fn get_flow_config(
        &self,
        project_id: ProjectId,
        flow_type: sid_core::models::FlowType,
    ) -> Result<Option<sid_core::models::FlowConfig>> {
        CoordinodeBackend::get_flow_config(self, project_id, flow_type).await
    }

    async fn save_flow_config(
        &self,
        config: &sid_core::models::FlowConfig,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::save_flow_config(self, config, ctx).await
    }

    async fn list_flow_configs(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<sid_core::models::FlowConfig>> {
        CoordinodeBackend::list_flow_configs(self, project_id).await
    }

    async fn create_flow_action(
        &self,
        action: &sid_core::models::FlowAction,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_flow_action(self, action, ctx).await
    }

    async fn update_flow_action(
        &self,
        action: &sid_core::models::FlowAction,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_flow_action(self, action, ctx).await
    }

    async fn get_flow_action(
        &self,
        id: sid_core::models::FlowActionId,
    ) -> Result<Option<sid_core::models::FlowAction>> {
        CoordinodeBackend::get_flow_action(self, id).await
    }

    async fn list_flow_actions(
        &self,
        project_id: ProjectId,
        flow_type: sid_core::models::FlowType,
        action_point: Option<sid_core::models::ActionPoint>,
    ) -> Result<Vec<sid_core::models::FlowAction>> {
        CoordinodeBackend::list_flow_actions(self, project_id, flow_type, action_point).await
    }

    async fn replay_dead_delivery(
        &self,
        id: sid_core::models::WorkId,
        kind: &sid_core::models::WorkKind,
        ctx: MutationContext,
    ) -> Result<sid_core::models::WorkReplay> {
        CoordinodeBackend::replay_dead_delivery(self, id, kind, ctx).await
    }

    async fn delete_flow_action(
        &self,
        id: sid_core::models::FlowActionId,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::delete_flow_action(self, id, ctx).await
    }

    // === BRANDING ===

    async fn create_branding_config(
        &self,
        config: &sid_core::models::BrandingConfig,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_branding_config(self, config, ctx).await
    }

    async fn update_branding_draft(
        &self,
        config: &sid_core::models::BrandingConfig,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::update_branding_draft(self, config, ctx).await
    }

    async fn publish_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
        project_id: ProjectId,
        at: Timestamp,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::publish_branding_config(self, id, project_id, at, ctx).await
    }

    async fn get_published_branding(
        &self,
        project_id: ProjectId,
    ) -> Result<Option<sid_core::models::BrandingConfig>> {
        CoordinodeBackend::get_published_branding(self, project_id).await
    }

    async fn get_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
    ) -> Result<Option<sid_core::models::BrandingConfig>> {
        CoordinodeBackend::get_branding_config(self, id).await
    }

    async fn list_branding_configs(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<sid_core::models::BrandingConfig>> {
        CoordinodeBackend::list_branding_configs(self, project_id).await
    }

    async fn delete_branding_config(
        &self,
        id: sid_core::models::BrandingConfigId,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::delete_branding_config(self, id, ctx).await
    }

    // === INVITES AND REGISTRATION SOURCES ===

    async fn create_invites(&self, invites: &[Invite], ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::create_invites(self, invites, ctx).await
    }

    async fn get_invite(&self, id: InviteId) -> Result<Option<Invite>> {
        CoordinodeBackend::get_invite(self, id).await
    }

    async fn get_invite_by_code(&self, code: &str) -> Result<Option<Invite>> {
        CoordinodeBackend::get_invite_by_code(self, code).await
    }

    async fn list_invites(
        &self,
        filter: &InviteFilter,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<Invite>> {
        CoordinodeBackend::list_invites(self, filter, offset, limit).await
    }

    async fn count_invites(&self, filter: &InviteFilter) -> Result<u64> {
        CoordinodeBackend::count_invites(self, filter).await
    }

    async fn list_invite_redemptions(
        &self,
        id: InviteId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<sid_core::models::InviteRedemption>> {
        CoordinodeBackend::list_invite_redemptions(self, id, offset, limit).await
    }

    async fn import_invite_redemption(
        &self,
        id: InviteId,
        redemption: &sid_core::models::InviteRedemption,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_invite_redemption(self, id, redemption, ctx).await
    }

    async fn receive_invitation(
        &self,
        received: &sid_core::models::ReceivedInvitation,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::receive_invitation(self, received, ctx).await
    }

    async fn list_received_invitations(
        &self,
        profile: ProfileId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<(sid_core::models::ReceivedInvitation, Invite)>> {
        CoordinodeBackend::list_received_invitations(self, profile, offset, limit).await
    }

    async fn dismiss_received_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::dismiss_received_invitation(self, profile, id, ctx).await
    }

    async fn export_received_invitations(
        &self,
    ) -> Result<Vec<sid_core::models::ReceivedInvitation>> {
        CoordinodeBackend::export_received_invitations(self).await
    }

    async fn purge_ended_received_invitations(&self) -> Result<u64> {
        CoordinodeBackend::purge_ended_received_invitations(self).await
    }

    async fn create_invite_with_payload(
        &self,
        invite: &Invite,
        payload: &sid_core::models::ApplicationPayload,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_invite_with_payload(self, invite, payload, ctx).await
    }

    async fn invitation_standing(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> Result<sid_core::models::InvitationStanding> {
        CoordinodeBackend::invitation_standing(self, profile, id).await
    }

    async fn accepted_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
    ) -> Result<
        Option<(
            sid_core::models::AcceptedInvitation,
            Option<sid_core::models::ApplicationPayload>,
        )>,
    > {
        CoordinodeBackend::accepted_invitation(self, profile, id).await
    }

    async fn export_invitation_results(&self) -> Result<sid_core::models::InvitationResults> {
        CoordinodeBackend::export_invitation_results(self).await
    }

    async fn import_accepted_invitation(
        &self,
        accepted: &sid_core::models::AcceptedInvitation,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_accepted_invitation(self, accepted, ctx).await
    }

    async fn purge_invitation_results(&self, now: Timestamp) -> Result<u64> {
        CoordinodeBackend::purge_invitation_results(self, now).await
    }

    async fn revoke_invite(&self, id: InviteId, ctx: MutationContext) -> Result<()> {
        CoordinodeBackend::revoke_invite(self, id, ctx).await
    }

    async fn keep_invite_receiver(
        &self,
        id: InviteId,
        receiver: sid_core::models::InviteReceiver,
        ctx: MutationContext,
    ) -> Result<Option<sid_core::models::InviteReceiver>> {
        CoordinodeBackend::keep_invite_receiver(self, id, receiver, ctx).await
    }

    async fn get_registration_source(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<RegistrationSource>> {
        CoordinodeBackend::get_registration_source(self, profile_id).await
    }

    async fn import_registration_source(
        &self,
        profile_id: ProfileId,
        source: &RegistrationSource,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::import_registration_source(self, profile_id, source, ctx).await
    }

    async fn count_registrations_by_source(
        &self,
        since: Timestamp,
    ) -> Result<Vec<(RegistrationSourceType, u64)>> {
        CoordinodeBackend::count_registrations_by_source(self, since).await
    }

    async fn top_referrers(&self, since: Timestamp, limit: u64) -> Result<Vec<(ProfileId, u64)>> {
        CoordinodeBackend::top_referrers(self, since, limit).await
    }

    // === JOBS AND AUDIT RETENTION ===

    async fn try_job_lock(&self, job: i64) -> Result<Option<JobLock>> {
        CoordinodeBackend::try_job_lock(self, job).await
    }

    async fn ensure_audit_partition(&self, month_start: jiff::civil::Date) -> Result<bool> {
        // Audit records live in one store here: nothing to prepare.
        if month_start.day() != 1 {
            return Err(SidError::Validation(format!(
                "{month_start} is not the first day of a month"
            )));
        }
        Ok(false)
    }

    async fn drop_expired_audit_records(
        &self,
        cut_before: Timestamp,
        ctx: MutationContext,
    ) -> Result<u64> {
        CoordinodeBackend::drop_expired_audit_records(self, cut_before, ctx).await
    }

    // === NOTIFICATION PREFERENCES ===

    async fn get_notification_preferences(
        &self,
        profile_id: ProfileId,
    ) -> Result<Option<sid_core::models::notification::NotificationPreferences>> {
        CoordinodeBackend::get_notification_preferences(self, profile_id).await
    }

    async fn save_notification_preferences(
        &self,
        preferences: &sid_core::models::notification::NotificationPreferences,
        replaced: Option<&sid_core::models::notification::NotificationPreferences>,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::save_notification_preferences(self, preferences, replaced, ctx).await
    }

    // === PUSH SUBSCRIPTIONS ===

    async fn set_push_subscription(
        &self,
        subscription: &sid_core::models::PushSubscription,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::set_push_subscription(self, subscription, ctx).await
    }

    async fn list_push_subscriptions(
        &self,
        profile: ProfileId,
    ) -> Result<Vec<sid_core::models::PushSubscription>> {
        CoordinodeBackend::list_push_subscriptions(self, profile).await
    }

    async fn remove_push_subscription(
        &self,
        profile: ProfileId,
        endpoint: sid_core::models::PushEndpointDigest,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::remove_push_subscription(self, profile, endpoint, ctx).await
    }

    // === INTEGRITY ===

    async fn count_orphaned_sessions(&self) -> Result<u64> {
        CoordinodeBackend::count_orphaned_sessions(self).await
    }

    async fn count_orphaned_credentials(&self) -> Result<u64> {
        CoordinodeBackend::count_orphaned_credentials(self).await
    }

    async fn count_orphaned_role_assignments(&self) -> Result<u64> {
        CoordinodeBackend::count_orphaned_role_assignments(self).await
    }

    // === ACCESS REQUESTS ===

    async fn create_access_request(
        &self,
        request: &AccessRequest,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_access_request(self, request, ctx).await
    }

    async fn get_access_request(&self, id: AccessRequestId) -> Result<Option<AccessRequest>> {
        CoordinodeBackend::get_access_request(self, id).await
    }

    async fn list_pending_access_requests(&self) -> Result<Vec<AccessRequest>> {
        CoordinodeBackend::list_pending_access_requests(self).await
    }

    async fn export_access_requests(&self) -> Result<Vec<AccessRequest>> {
        CoordinodeBackend::export_access_requests(self).await
    }

    async fn decide_access_request(
        &self,
        request: &AccessRequest,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::decide_access_request(self, request, ctx).await
    }

    async fn approve_access_request(
        &self,
        request: &AccessRequest,
        grant: &RoleAssignment,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::approve_access_request(self, request, grant, ctx).await
    }

    // === PASSWORD RESET ===

    async fn create_reset_session(
        &self,
        session: &sid_core::models::PasswordResetSession,
        ctx: MutationContext,
    ) -> Result<()> {
        CoordinodeBackend::create_reset_session(self, session, ctx).await
    }

    async fn get_reset_session(
        &self,
        id: sid_core::models::ResetSessionId,
    ) -> Result<Option<sid_core::models::PasswordResetSession>> {
        CoordinodeBackend::get_reset_session(self, id).await
    }

    async fn export_reset_sessions(&self) -> Result<Vec<sid_core::models::PasswordResetSession>> {
        CoordinodeBackend::export_reset_sessions(self).await
    }

    async fn verify_reset_session(
        &self,
        id: sid_core::models::ResetSessionId,
        ctx: MutationContext,
    ) -> Result<bool> {
        CoordinodeBackend::verify_reset_session(self, id, ctx).await
    }

    async fn complete_password_reset(
        &self,
        id: sid_core::models::ResetSessionId,
        credential: &Credential,
        history: Option<&HistoryCommit>,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> Result<Option<Vec<Session>>> {
        CoordinodeBackend::complete_password_reset(self, id, credential, history, end, ctx).await
    }

    async fn change_password_replacing_sessions(
        &self,
        id: CredentialId,
        expected: &[u8],
        new: &Credential,
        history: Option<&HistoryCommit>,
        sessions: sid_plugin::storage::SessionReplacement<'_>,
        ctx: MutationContext,
    ) -> Result<Option<Vec<Session>>> {
        CoordinodeBackend::change_password_replacing_sessions(
            self, id, expected, new, history, sessions, ctx,
        )
        .await
    }

    async fn count_active_reset_sessions(&self, profile_id: ProfileId) -> Result<u32> {
        CoordinodeBackend::count_active_reset_sessions(self, profile_id).await
    }

    async fn delete_expired_reset_sessions(&self, ctx: MutationContext) -> Result<u64> {
        CoordinodeBackend::delete_expired_reset_sessions(self, ctx).await
    }

    // === EMAIL PROVIDER ===

    async fn get_email_provider_config(
        &self,
    ) -> Result<Option<sid_core::models::EmailProviderConfig>> {
        self.email_provider().await
    }

    async fn upsert_email_provider_config(
        &self,
        config: &sid_core::models::EmailProviderConfig,
        ctx: MutationContext,
    ) -> Result<()> {
        self.set_email_provider(config, ctx).await
    }
}
