// SPDX-License-Identifier: AGPL-3.0-only
//! Domain models for StructuredID.

/// `FromStr` accepting exactly the values `as_str` writes; anything else is
/// refused, never read as a default.
macro_rules! parse_stored {
    ($t:ident, $what:literal, [$($v:ident),+ $(,)?]) => {
        impl std::str::FromStr for $t {
            type Err = String;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                [$(Self::$v),+]
                    .into_iter()
                    .find(|v| v.as_str() == s)
                    .ok_or_else(|| format!("unknown {}: {s:?}", $what))
            }
        }
    };
}

pub mod access_request;
pub mod admitted_disclosure;
pub mod anomaly_event;
pub mod application;
pub mod application_pages;
pub mod audit;
pub mod auth_code;
pub mod auth_flow;
pub mod authorization_operation;
pub mod authz;
pub mod backchannel_logout;
pub mod binding_disclosure;
pub mod blob;
pub mod bootstrap_policy;
pub mod branding;
pub mod ceremony_key;
pub mod certificate;
pub mod claim_mapping;
pub mod consent;
pub mod credential;
pub mod device;
pub mod device_attestation;
pub mod device_authorization;
pub mod directory;
pub mod directory_query;
pub mod dpop;
pub mod durable_work;
pub mod email_provider;
pub mod enforcement;
pub mod entry_connection;
pub mod event;
pub mod instance_secret;
pub mod invite;
pub mod ip_reputation;
pub mod login_settings;
pub mod machine_user;
pub mod magic_link;
pub mod maintenance;
pub mod mapped_claims;
pub mod mfa;
pub mod mutation;
pub mod native_session;
pub mod notification;
pub mod oauth2_client;
pub mod oidc_issuer;
pub mod operation;
pub mod organization;
pub mod own_use;
pub mod password_history;
pub mod password_reset;
pub mod pat;
pub mod principal;
pub mod principal_contest;
pub mod principal_verification;
pub mod profile;
pub mod profile_email;
pub mod profile_metadata;
pub mod profile_phone;
pub mod project;
pub mod provisioning_connector;
pub mod push_subscription;
pub mod refresh_token;
pub mod registration;
pub mod registration_source;
pub mod reported_session;
pub mod revocation;
pub mod scim_outbound;
pub mod security_policy;
pub mod service_binding;
pub mod session;
pub mod session_end;
pub mod site_enrollment;
pub mod status_policy;
pub mod upstream_identity;
pub mod upstream_provider;
pub mod username;
pub mod web_settings;
pub mod webauthn;

pub use access_request::{AccessRequest, AccessRequestId, AccessRequestStatus};
pub use anomaly_event::{AnomalyEventId, AnomalyEventRecord};
pub use application::{
    Application, ApplicationId, ProtectedResource, ResourceAccess, ResourceId, ResourceIndicator,
    ResourceState, SystemIntegration, scope_list,
};
pub use application_pages::{
    ApplicationPage, ApplicationPages, BoundPage, EarlierPage, InvalidPages, PagePurpose,
    PageRegistrationId, RequestedFor,
};
pub use audit::{ActorType, AuditEntry, AuditError, AuditOutcome, AuditRecord, ChainHead};
pub use auth_code::{AuthCodeError, AuthCodeRedemption, AuthorizationCode, ExchangedCode};
pub use auth_flow::{
    ActionConfig, ActionOnError, ActionPoint, ActionType, FlowAction, FlowActionId, FlowConfig,
    FlowType, StepConfig,
};
pub use authorization_operation::{
    AUTHORIZATION_OPERATION_LIFETIME_SECS, AuthorizationDecision, AuthorizationOperation,
    AuthorizationOperationId, AuthorizationStatus, ClaimChoice, ClaimSharing, CompletionOutcome,
    DecisionOutcome, DecisionStep, InvitationDecision,
};
pub use authz::{
    ACCEPTANCE_READ, AUTHZ_ADMINISTER, AUTHZ_CHECK, AdminEnvelope, AdminOperation, AssignmentFence,
    AssignmentProvenance, AssignmentSet, AssignmentSetChange, AuthorityBasis, AuthzPrincipal,
    CedarPolicy, CedarPolicyId, ENROLLMENT_API_SCOPES, EnvelopeError, Group, GroupId, GroupMember,
    INSTALLATION_ADMINISTRATOR_ROLE, INSTALLATION_SCOPE, INVITE_ACTIONS, INVITE_CREATE,
    INVITE_ISSUER_ROLE, INVITE_READ, INVITE_REVOKE, PERMISSION_CHECKER_ROLE, PolicyAuthority,
    PolicyEffect, PolicyOperation, PolicyScope, ProfileGrant, ProfileGrantId, RecipientKind, Role,
    RoleAssignment, RoleAssignmentId, RoleAssignmentPrincipal, RoleEditFence, RoleId,
    SCIM_ACTION_PREFIX, SCIM_ACTIONS, SCIM_GROUP_CREATE, SCIM_GROUP_DELETE, SCIM_GROUP_MEMBERSHIP,
    SCIM_GROUP_READ, SCIM_GROUP_UPDATE, SCIM_PROVISIONER_ROLE, SCIM_USER_CREATE,
    SCIM_USER_DEACTIVATE, SCIM_USER_DELETE, SCIM_USER_READ, SCIM_USER_UPDATE, SIGNING_KEY_ACTIONS,
    SIGNING_KEY_CHANGE, SIGNING_KEY_READ, ScopeType, SodConflictRule, TOKEN_INSPECTOR_ROLE,
    TOKEN_INTROSPECT, Uncovered, is_invite_action,
};
pub use backchannel_logout::{
    LOGOUT_DELIVERY_KIND, LogoutDelivery, LogoutFailure, LogoutRetries, LogoutRetriesByClient,
    TooManyLogoutRetries, logout_work_id,
};
pub use blob::{BlobError, BlobMeta, BlobStorageStatus, EncryptedBlob};
pub use bootstrap_policy::{AdministrativeWork, BootstrapPolicy, CentralAdoption};
pub use branding::{
    BackgroundConfig, BrandingAssets, BrandingConfig, BrandingConfigId, BrandingStatus,
    BrandingText, ButtonStyle, DarkModeConfig, DarkModeTokens, DesignTokens,
};
pub use ceremony_key::CeremonyKey;
pub use certificate::{Certificate, CertificateId, CertificateType};
pub use claim_mapping::{ClaimMapping, ClaimTransform};
pub use consent::{
    ClaimGrant, ClaimGrantId, ClaimLevel, ClaimRequest, ClaimSubscription, ClaimType, ConsentId,
    ConsentMode, ConsentRecord, ConsentStatus, DisclosedValue, ScopeGrant,
};
pub use credential::{
    ActiveCredential, Credential, CredentialData, CredentialFence, CredentialId,
    CredentialRevocation, CredentialType, PolicyEvidence, PrincipalAssignmentFence, SignInProof,
    StoredUserHandle, UpstreamLinkFence, WebAuthnUserHandle,
};
pub use device::{Device, DeviceAssurance, DeviceId, DeviceTrustChange, DeviceType};
pub use device_attestation::{
    AttestationStatus, DeviceAttestation, DeviceAttestationFormat, DeviceAttestationId,
    DeviceEnrollment, EnrollmentTarget, KeyStorageType,
};
pub use device_authorization::{
    DEVICE_CODE_LIFETIME_SECS, DEVICE_CODE_POLL_INTERVAL_SECS, DeviceAuthCodeId,
    DeviceAuthDecision, DeviceAuthStatus, DeviceAuthorizationCode, DeviceCodeRedemption,
    DevicePoll, USER_CODE_LENGTH,
};
pub use directory::{
    AssignmentsOf, DirectoryGroupWrite, DirectoryResource, DirectoryRight, DirectoryRights,
    DirectorySource, DirectoryTarget, DirectoryUserId, DirectoryUserWrite, DirectoryWriteMode,
    GroupAssignment, ManagementOutcome, SourceWrite,
};
pub use directory_query::{
    DirectoryAttribute, DirectoryFilter, DirectoryLogins, DirectoryOperator, DirectoryPage,
    DirectoryQuery, DirectoryUser,
};
pub use dpop::{DPopBinding, DPopProof, HttpMethod};
pub use durable_work::{
    ABANDONED_LAST_ATTEMPT, ClaimedWork, EndedWork, FailedWorkCursor, NewWork, WorkCompletion,
    WorkFailure, WorkId, WorkKind, WorkRecord, WorkReplay, WorkSnapshot, WorkState,
};
pub use email_provider::{
    EmailConfigProblem, EmailProviderConfig, EmailSetting, MailServer, SealedEmailProvider,
    SealedXOAuth2, SmtpAuthMethod, SmtpEncryption, XOAuth2Config, XOAuth2Provider,
};
pub use enforcement::{EnforcementAction, EnforcementDecision, PolicyViolation, RequiredAction};
pub use entry_connection::{
    ClientCredential, ClientRegistration, ConnectionOwner, EntryConnection, EntryHandle,
};
pub use event::{
    EVENT_ADDRESSED_KIND, EVENT_DELIVERY_KIND, EVENT_RELAY_ATTEMPTS, EVENT_RELAY_KIND, Event,
    EventDelivery, EventFamily, EventFilter, EventHandoff, EventPlan, EventRelay, EventRoute,
    HandoffState, RequiredReceiver, WorkRecipient, addressed_events_mark, event_route,
};
pub use instance_secret::InstanceSecret;
pub use invite::{
    AcceptedInvitation, ApplicationPayload, INVITE_CODE_LENGTH, InvitationConfirmation,
    InvitationResults, InvitationStanding, Invite, InviteAddressee, InviteCreator, InviteDisplay,
    InviteFilter, InviteId, InviteReceiver, InviteRedemption, InviteStatus,
    MAX_APPLICATION_PAYLOAD, MAX_INVITE_LABEL, PresentedInvite, ReceivedInvitation,
    RequestedInvitation, generate_invite_code, is_invite_label, normalize_invite_code,
};
pub use ip_reputation::IpReputation;
pub use login_settings::{
    AcceptedAdmission, AdmittedSources, ComparisonReason, EntryAdmission,
    InvalidPlatformAdmissions, InvalidSourceName, LoginSettings, MAX_ADMITTED_SOURCES,
    MAX_SOURCE_NAME_CHARS, Origin, PendingComparison, PlatformAdmissions, SourceNames,
};
pub use machine_user::{
    CredentialStatus, ImpersonationGrant, ImpersonationTargetType, MachineCredentialType,
    MachineOwner, MachineRestrictions, MachineUser, MachineUserCredential, MachineUserId,
    MachineUserStatus, MachineUserType, OwnerType,
};
pub use magic_link::{
    MAGIC_LINK_EMAIL_KIND, MAGIC_LINK_EXPIRY_SECS, MAGIC_LINK_RATE_LIMIT_MAX, MagicLinkSession,
    magic_link_sealing_context,
};
pub use maintenance::{
    MaintenanceHolding, MaintenanceLevel, MaintenanceState, MaintenanceTransition, MutationPurpose,
};
pub use mapped_claims::MappedClaims;
pub use mfa::{
    ChallengeStatus, EnrollmentStatus, FactorCategory, FactorProperties, MfaChallenge,
    MfaEnrollment, MfaMethod, PhishingResistance, RecoveryCode, RecoveryCodeSet,
};
pub use mutation::{ActorFence, CeremonyConsumption, CredentialSpend, MutationContext};
pub use native_session::{
    NATIVE_EXCHANGE_LEN, NATIVE_GENERATION_SIZE_MAX, NativeExchange, NativeGeneration,
    NativeGenerationState, NativePresented, NativeRotation, NativeRotationDecision,
    NativeRotationOutcome, SessionGrants, StoredNativeGeneration,
};
pub use notification::{
    DeliveryResult, DeliveryStatus, NotificationChannel, NotificationId, NotificationPriority,
    NotificationRequest,
};
pub use oauth2_client::{
    ApplicationType, ClientKeySet, DeclaredWhileOff, DpopMode, DpopPolicy, DpopRefusal,
    InitialAccessToken, InitialAccessTokenId, LoginStrategy, OAuth2Client, ProofMaxAge,
    ProofMaxAgeOutOfRange, RegistrationPolicy, SubjectType, TokenEndpointAuthMethod,
};
pub use oidc_issuer::{
    IssuerAuthority, IssuerHandle, IssuerId, IssuerPublicKey, IssuerSigningKey,
    KeyActivationRefusal, KeyState, OidcIssuer, SigningAlgorithm,
};
pub use operation::{
    DEFAULT_RESULT_BYTES, IssuedOperationPeriod, OperationCompletion, OperationContext,
    OperationKey, OperationPeriod, OperationPeriodPolicy, OperationPeriodRecord,
    OperationPeriodRefusal, OperationPeriodState, OperationRecord, OperationResourceBinding,
};
pub use organization::{OrgId, OrgStatus, OrgType, Organization, OrganizationReference, SiteId};
pub use password_history::{
    AbandonedEnrollment, CLEANUP_SETTLED_NAMESPACE, CleanupSettled, ENROLLMENT_ADMISSION_KIND,
    EnrollmentAdmission, EnrollmentCleanup, HistoryArchive, HistoryCommit, HistoryEntry,
    HistoryEpoch, HistoryEpochDescriptor, HistoryEpochId, HistoryEpochUse, HistoryEvidence,
    HistoryKsf, HistoryLiveSet, HistoryPreparation, HistorySuite, KeyArchive, KeyAuditRecord,
    KeyEpoch, KeyEpochs, KeyLifecycle, KeyStoreRecords, KeyUse, NewKeyEpoch, OWNER_PURGE_KIND,
    OwnerPurge, PasswordHistory, PurgedOwner, RelayedCleanup, WrappedHistoryKey, cleanup_successor,
    history_key_context,
};
pub use password_reset::{
    PASSWORD_RESET_EMAIL_KIND, PasswordResetSession, RESET_SESSION_TTL_SECS, ResetSessionId,
    ResetSessionStatus, password_reset_sealing_context,
};
pub use pat::{PatId, PatModel, PatStatus, PersonalAccessToken};
pub use principal::{
    EmailKeyDisposition, EmailKeyOutcome, EmailPolicyActivation,
    INSTALLATION_EMAIL_POLICY_REVISION, Principal, PrincipalBinding, PrincipalBindingId,
    PrincipalEligibility, PrincipalEntity, PrincipalId, PrincipalType, QuarantinedPrincipal,
    StoredPrincipal, UnknownPrincipalType, check_principal_eligibility, federated_subject_parts,
    federated_subject_value, issued_subject_of,
};
pub use principal_contest::{
    ContestCheck, PRINCIPAL_CONTEST_CHECK_ATTEMPTS, PRINCIPAL_CONTEST_CHECK_KIND,
};
pub use principal_verification::{AssuranceLevel, VerificationSource};
pub use principal_verification::{PrincipalVerification, VerificationId};
pub use profile::{
    ClosureMode, ClosureRequest, EXPORT_DOWNLOAD_WINDOW_HOURS, ExportFormat, ExportJob,
    ExportStatus, IDENTIFIER_QUARANTINE_DAYS, LegalHold, MAX_CANCEL_CYCLES_PER_YEAR, Profile,
    ProfileAssurance, ProfileId, ProfileStatus, ProfileType, ProfileVisibility,
};
pub use profile_email::{EmailLabel, EmailSettings, ProfileEmail, ProfileEmailId};
pub use profile_metadata::ProfileMetadata;
pub use profile_phone::{PhoneLabel, PhoneSettings, ProfilePhone, ProfilePhoneId};
pub use project::{Project, ProjectChange, ProjectId};
pub use provisioning_connector::{
    ConnectorCredentialKind, ConnectorState, ProvisioningConnector, ProvisioningConnectorId,
    ProvisioningCredential, ProvisioningCredentialId, ProvisioningDirection,
};
pub use push_subscription::{MAX_PUSH_SUBSCRIPTIONS, PushEndpointDigest, PushSubscription};
pub use refresh_token::{RefreshToken, RefreshTokenError, ValidatedRefreshToken};
pub use registration::{
    Admission, EnrollmentGate, NewRegistration, NewUserHandle, RegistrationTarget,
    SignupIdentifier, SourceRecording,
};
pub use registration_source::{RegistrationSource, RegistrationSourceType, UtmParams};
pub use reported_session::{
    ApplicationSessionReport, ApplicationTermination, IssuedSessionState, REPORT_KEPT_AFTER_EXPIRY,
    ReportOutcome, ReportWrite, ReportedApplicationSession, ReportedState, StoredReport,
};
pub use revocation::{
    CascadeEntry, CascadeTier, ProfileRevocation, RevocationCounts, RevocationId, RevocationMode,
    RevocationReason, RevocationRequest, RevocationTarget,
};
pub use scim_outbound::{
    AttributeMapping, AttributeMappingEntry, GroupMappingEntry, GroupPushConfig, MappingSource,
    OutboundAuthConfig, OutboundDlqEntry, OutboundEntityType, OutboundSyncConfig,
    ScimOutboundRecord, ScimOutboundTarget, ScimOutboundTargetId, outbound_credential_context,
};
pub use security_policy::{
    AuthPolicy, CountryMode, CurrentPasswordRule, DevicePolicy, EnforcementConfig, EnforcementMode,
    EnrollmentMode, EnrollmentPolicy, GraceExpiryAction, InviteConfig, MfaEnforcement,
    NetworkPolicy, NetworkViolationReaction, PasswordPolicy, PrincipalPolicy, SecurityPolicy,
    SecurityPolicyId, SessionDecayConfig, SessionPolicy,
};
pub use service_binding::{BindingId, BindingScope, EmptyBindingScope, ServiceBinding};
pub use session::{
    AuthLevel, BrowserCsrfToken, BrowserRotation, BrowserSecretHash, ExternalSignIn,
    GrantAuthentication, IssuedSubject, Session, SessionAuthentication, SessionDecayLevel,
    SessionFilter, SessionId, SessionInterval,
};
pub use session_end::{
    SESSION_REVOCATION_ATTEMPTS, SESSION_REVOCATION_KIND, SESSION_REVOCATION_WINDOW, SessionEnd,
    SessionRevocation,
};
pub use site_enrollment::{AdmissionPublication, SITE_ADMISSION_PUBLICATION_KIND, SiteEnrollment};
pub use status_policy::{OfflineLimits, StatusEvidence, StatusPolicy, StatusRequirement};
pub use upstream_identity::{UpstreamIdentity, UpstreamIdentityId, UpstreamLogin};
pub use upstream_provider::{
    ProviderTrustCategory, UpstreamProtocol, UpstreamProvider, UpstreamProviderId,
    client_secret_context,
};
pub use username::{
    SuspensionReason, UsernameError, UsernameStatus, validate_corporate_login, validate_username,
};
pub use web_settings::{
    CookieScope, DEFAULT_CONSOLE_PATH, PasskeySignIn, PasskeySignInError, ServedDomain, SiteCounts,
    WebSettings, is_full_domain, is_host_name, is_ui_mount,
};
pub use webauthn::{AttestationFormat, WebAuthnCredential, WebAuthnTransport};
