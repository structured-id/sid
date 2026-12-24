// SPDX-License-Identifier: AGPL-3.0-only
//! Opening an installation on its store: the state every engine of the
//! installation shares, created on first start and reopened afterwards. The
//! host supplies the store and typed settings; nothing is read from the
//! environment, and no provider is installed globally.

use std::path::PathBuf;
use std::sync::Arc;

use secrecy::SecretString;
use sid_authn::issuer::IssuerRegistry;
use sid_authn::jwt::AccessTokenTtl;
use sid_authn::opaque::OpaqueRouter;
use sid_authn::revocation_cache::RevocationCache;
use sid_core::models::{
    AuditEntry, BootstrapPolicy, CentralAdoption, OidcIssuer, Organization, ProtectedResource,
};
use sid_crypto::CryptoPrimitives;
use sid_keys::KeyManager;
use sid_plugin::StorageBackend;
use sid_plugin::cache::CacheBackend;
use url::Url;

/// What a host decides about an installation it opens.
pub struct InstallationSettings {
    /// The master key file the field-encryption key versions open under; it
    /// lives outside the store, so a copy of the store alone opens no secret.
    pub master_key: PathBuf,
    /// The cryptographic primitives the host selected for key management.
    pub crypto: Arc<dyn CryptoPrimitives>,
    /// The shared cache that carries revocations to the other replicas.
    pub cache: Arc<dyn CacheBackend>,
    /// The longest access token lifetime: a revocation is kept that long.
    pub access_token_ttl: AccessTokenTtl,
    /// Who manages the installation; `None` keeps what is recorded.
    pub management: Option<Management>,
    /// The separation-of-duties conflicts an administrator is warned of. They
    /// belong to the installation configuration, never to its store.
    pub sod_warnings: Vec<sid_core::models::SodConflictRule>,
    /// How the open finds the installation's organization and issuer.
    pub issuer_selection: IssuerSelection,
}

/// How an open finds the installation's organization and issuer.
#[derive(Clone)]
pub enum IssuerSelection {
    /// The organization named by `issuer`'s host and the base issuer at
    /// that root, created on the first start and kept after: a standalone
    /// or embedded installation provisions itself. The URL must have a host.
    ProvisionAtRoot { issuer: Url },
    /// The base issuer at `issuer`, for an empty store set up as a site of an
    /// existing organization, a new one or a registered one resumed: the
    /// organization is the chosen one the platform certified this
    /// installation's new site key for, never a new one. Until that
    /// certificate is given and accepted the open refuses with what the
    /// organization's manager needs. A store already holding an organization
    /// opens as [`ProvisionAtRoot`](Self::ProvisionAtRoot) would.
    ExistingOrganizationAtRoot {
        issuer: Url,
        setup: crate::site_setup::SiteSetup,
    },
    /// Only what the installation's preparation registered: the stored
    /// organization and its issuer, which must carry this handle; the issuer
    /// URL is that record's, no other. A missing or different one refuses the
    /// open; nothing is created in its place.
    Registered(sid_core::models::oidc_issuer::IssuerHandle),
}

/// What wraps the installation DEK (and through it the OPAQUE server setup).
/// Rotating it re-encrypts the same DEK forward, so the setup and every
/// stored password stay as they are.
enum DekCustody {
    /// The installation's field key manager: the host's own custody.
    FieldKeys,
    /// A key manager the deployment supplies apart from the field keys.
    Separate(Arc<dyn KeyManager>),
}

/// Who manages an installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Management {
    /// Managed centrally: it offers no local administrator claim.
    Central,
    /// Managed by its own administrator, claimed locally.
    SelfManaged,
}

/// An opened installation: its keys, organization, issuer and the shared
/// components built on them.
pub struct Installation {
    pub storage: Arc<dyn StorageBackend>,
    /// Field encryption of every stored secret.
    pub key_manager: Arc<dyn KeyManager>,
    /// The installation's organization.
    pub organization: Organization,
    /// The organization's OIDC issuer.
    pub issuer: OidcIssuer,
    /// The authorization API resource a permission checker's token targets.
    pub authorization_api: ProtectedResource,
    /// The enrollment API resource an invite-issuing service's token targets.
    pub enrollment_api: ProtectedResource,
    /// The issuer's signing-key API resource a managing service's token
    /// targets to administer its token-signing keys.
    pub signing_key_api: ProtectedResource,
    /// The installation's issuers and their signers.
    pub issuers: Arc<IssuerRegistry>,
    /// OPAQUE on the installation's server setups.
    pub opaque_router: Arc<OpaqueRouter>,
    /// Revocations committed in the store, carried to the other replicas.
    pub revocation_cache: Arc<RevocationCache>,
    /// The key every replica signs and checks proof-of-work challenges with.
    pub captcha_pow_key: [u8; 32],
    /// The configured separation-of-duties warnings, for authorization
    /// management.
    pub sod_warnings: Arc<sid_authz::sod::SodService>,
    /// Receives the other processes' revocations while it is held: a host
    /// taking the installation apart keeps it as long as it serves.
    pub revocation_listener: sid_authn::revocation_cache::RevocationListener,
}

/// Why an installation does not open. Nothing is served from a store that
/// refused one of these steps.
#[derive(Debug, thiserror::Error)]
pub enum InstallationError {
    #[error("{step}: {source}")]
    Store {
        step: &'static str,
        #[source]
        source: sid_core::Error,
    },
    #[error("field-encryption key manager: {0}")]
    FieldKeys(#[source] sid_authn::field_keys::FieldKeyError),
    #[error("{step}: {source}")]
    InstanceSecret {
        step: &'static str,
        #[source]
        source: sid_authn::instance_secret::InstanceSecretError<core::convert::Infallible>,
    },
    #[error("OPAQUE server setup: {0}")]
    Opaque(#[source] sid_authn::opaque::server_setup::ServerSetupError),
    #[error("the issuer {0} has no host to name the installation's organization")]
    IssuerHost(Url),
    #[error("the installation has a local administrator: it is self-managed")]
    LocalAdministrator,
    #[error("the installation is centrally managed and never returns to a local claim")]
    CentrallyManaged,
    /// A registered installation whose store lacks what its preparation
    /// stored.
    #[error("the installation is not prepared: it has no stored {0}")]
    NotPrepared(&'static str),
    /// A registered installation whose stored issuer is not the one it was
    /// registered with.
    #[error("the stored issuer {stored} is not the registered issuer {registered}")]
    IssuerMismatch { stored: String, registered: String },
    /// The installation is not set up as its site yet, or its certificate is
    /// refused.
    #[error(transparent)]
    SiteSetup(#[from] crate::site_setup::SiteSetupError),
    /// A store part way through a site setup opened to provision a new
    /// organization: it stays in setup instead.
    #[error(
        "the store is part way through its setup as a site of an existing organization: \
         open it with that setup"
    )]
    SiteSetupUnfinished,
}

fn store(step: &'static str) -> impl FnOnce(sid_core::Error) -> InstallationError {
    move |source| InstallationError::Store { step, source }
}

impl Installation {
    /// Open the installation on `storage`, its DEK in the host's custody
    /// under the field keys. Every step is idempotent, so replicas opening it
    /// together reach the same state.
    pub async fn open(
        storage: Arc<dyn StorageBackend>,
        settings: InstallationSettings,
    ) -> Result<Self, InstallationError> {
        Self::open_in(storage, settings, DekCustody::FieldKeys).await
    }

    /// [`open`](Self::open), the installation DEK wrapped under `dek_keys`
    /// apart from the field keys: a server's rotatable Cluster KEK
    /// ([`KekKeyManager`](sid_authn::field_keys::KekKeyManager)).
    pub async fn open_with_dek_keys(
        storage: Arc<dyn StorageBackend>,
        settings: InstallationSettings,
        dek_keys: Arc<dyn KeyManager>,
    ) -> Result<Self, InstallationError> {
        Self::open_in(storage, settings, DekCustody::Separate(dek_keys)).await
    }

    async fn open_in(
        storage: Arc<dyn StorageBackend>,
        settings: InstallationSettings,
        dek_custody: DekCustody,
    ) -> Result<Self, InstallationError> {
        // A registered installation is checked against its store before
        // anything is written there: a store that is not the registered one
        // is refused unchanged. A self-provisioning one is named by its root.
        let selection = match &settings.issuer_selection {
            IssuerSelection::Registered(handle) => {
                Selected::Registered(registered_binding(storage.as_ref(), handle).await?)
            }
            IssuerSelection::ProvisionAtRoot { issuer } => Selected::AtRoot {
                domain: root_domain(issuer)?,
                issuer: issuer.clone(),
                setup: None,
            },
            IssuerSelection::ExistingOrganizationAtRoot { issuer, setup } => Selected::AtRoot {
                domain: root_domain(issuer)?,
                issuer: issuer.clone(),
                setup: Some(setup.clone()),
            },
        };
        // The field keys open before anything is written: a custody whose
        // master is lost refuses the open with the installation unchanged.
        let key_manager = sid_authn::field_keys::field_key_manager(
            storage.as_ref(),
            &settings.master_key,
            settings.crypto,
        )
        .await
        .map_err(InstallationError::FieldKeys)?;
        storage
            .ensure_system_project(AuditEntry::system("project.ensure_system", "system").into())
            .await
            .map_err(store("system project"))?;
        let captcha_pow_key =
            sid_authn::captcha::load_or_create_pow_key(storage.as_ref(), key_manager.as_ref())
                .await
                .map_err(|source| InstallationError::InstanceSecret {
                    step: "CAPTCHA key",
                    source,
                })?;
        use sid_authn::installation_dek::InstallationDekWrapping;
        let (dek_keys, wrapping) = match dek_custody {
            DekCustody::FieldKeys => (key_manager.clone(), InstallationDekWrapping::FieldKeys),
            DekCustody::Separate(keys) => (keys, InstallationDekWrapping::ClusterKek),
        };
        let opaque_router = Arc::new(
            sid_authn::opaque::server_setup::router(
                storage.as_ref(),
                storage.as_ref(),
                dek_keys.as_ref(),
                wrapping,
            )
            .await
            .map_err(InstallationError::Opaque)?,
        );
        let revocation_cache = Arc::new(RevocationCache::recorded_in(
            std::time::Duration::try_from(settings.access_token_ttl.duration())
                .expect("access token lifetime is positive"),
            settings.cache,
            storage.clone(),
        ));
        let revocation_listener = revocation_cache.listen().await;
        apply_management(storage.as_ref(), settings.management).await?;

        let organization = match &selection {
            Selected::AtRoot {
                issuer,
                setup: Some(setup),
                ..
            } => {
                // An installation provisioned at its root serves exactly its
                // base issuer there, the address FederationSite::served
                // derives from the stored issuer after start.
                let served = [crate::site_setup::base_issuer_entry(issuer)?];
                crate::site_setup::set_up(
                    storage.as_ref(),
                    key_manager.as_ref(),
                    issuer,
                    &served,
                    setup,
                )
                .await?
            }
            Selected::AtRoot {
                domain,
                setup: None,
                ..
            } => {
                if crate::site_setup::unfinished(storage.as_ref())
                    .await
                    .map_err(store("installation organization"))?
                {
                    return Err(InstallationError::SiteSetupUnfinished);
                }
                sid_authn::instance_org::ensure(storage.as_ref(), domain)
                    .await
                    .map_err(store("installation organization"))?
            }
            Selected::Registered((organization, _)) => organization.clone(),
        };
        let assigned = storage
            .assign_unowned_clients(
                organization.id,
                AuditEntry::system(
                    "application.organization_assigned",
                    organization.id.to_string(),
                )
                .into(),
            )
            .await
            .map_err(store(
                "assign applications to the installation organization",
            ))?;
        if assigned > 0 {
            tracing::info!(assigned, org = %organization.id, "applications assigned to the installation organization");
        }

        // The installation's base issuer, at its configured root origin. Its
        // key must open under this installation's master key, or the open
        // fails rather than signing with a key its published set lacks.
        let issuer = match selection {
            Selected::AtRoot { issuer, .. } => sid_authn::issuer::ensure_base_issuer(
                storage.as_ref(),
                key_manager.as_ref(),
                &issuer,
                organization.id,
            )
            .await
            .map_err(store("installation OIDC issuer"))?,
            Selected::Registered((_, issuer)) => issuer,
        };
        // The token target OIDC-only clients select.
        sid_authn::issuer::ensure_userinfo_resource(storage.as_ref(), &issuer)
            .await
            .map_err(store("installation UserInfo resource"))?;
        let authorization_api =
            sid_authn::issuer::ensure_authorization_api_resource(storage.as_ref(), &issuer)
                .await
                .map_err(store("installation authorization API resource"))?;
        let enrollment_api =
            sid_authn::issuer::ensure_enrollment_api_resource(storage.as_ref(), &issuer)
                .await
                .map_err(store("installation enrollment API resource"))?;
        let signing_key_api =
            sid_authn::issuer::ensure_signing_key_api_resource(storage.as_ref(), &issuer)
                .await
                .map_err(store("installation signing key API resource"))?;
        sid_authz::builtin::ensure_token_inspector_role(storage.as_ref())
            .await
            .map_err(store("token inspector role"))?;
        sid_authz::builtin::ensure_scim_provisioner_role(storage.as_ref())
            .await
            .map_err(store("SCIM provisioner role"))?;
        sid_authz::builtin::ensure_permission_checker_role(storage.as_ref())
            .await
            .map_err(store("permission checker role"))?;
        sid_authz::builtin::ensure_invite_issuer_role(storage.as_ref())
            .await
            .map_err(store("invite issuer role"))?;
        let issuers = Arc::new(
            IssuerRegistry::new(storage.clone(), key_manager.clone()).with_base_issuer(&issuer),
        );
        issuers
            .signer(&issuer)
            .await
            .map_err(store("installation OIDC issuer signing key"))?;

        Ok(Self {
            storage,
            key_manager,
            organization,
            issuer,
            authorization_api,
            enrollment_api,
            signing_key_api,
            issuers,
            opaque_router,
            revocation_cache,
            captcha_pow_key,
            sod_warnings: Arc::new(sid_authz::sod::SodService::new(settings.sod_warnings)),
            revocation_listener,
        })
    }

    /// Stop what the installation runs on its own (receiving revocations);
    /// on return it holds the host's store only through the components the
    /// host still holds. Dropping the installation stops the same, without
    /// waiting.
    pub async fn close(self) {
        self.revocation_listener.stop().await;
    }

    /// Authorization management of this installation, warning of the
    /// separation-of-duties conflicts its settings configure.
    pub fn authorization(
        &self,
        cedar: sid_authz::cedar::CedarService,
    ) -> crate::authorization::Authorization {
        crate::authorization::Authorization::new(self.storage.clone(), cedar)
            .with_sod_warnings(self.sod_warnings.clone())
    }

    /// The administrator claim token while the claim is open, for the host
    /// to hand to its operator.
    pub async fn admin_claim(&self) -> Result<Option<SecretString>, InstallationError> {
        sid_authn::admin_claim::open_claim(self.storage.as_ref(), self.key_manager.as_ref())
            .await
            .map_err(|source| InstallationError::InstanceSecret {
                step: "administrator claim",
                source,
            })
    }
}

/// The organization and issuer a registered installation's preparation
/// stored, its issuer carrying `handle`. A store missing either, or whose
/// issuer carries another handle, is not the registered installation.
/// What an open selected before writing: the registered organization and
/// issuer, or the root a self-provisioning installation is named by.
enum Selected {
    Registered((Organization, OidcIssuer)),
    AtRoot {
        domain: String,
        issuer: Url,
        /// The site of an existing organization an empty store is set up
        /// as, instead of a new organization.
        setup: Option<crate::site_setup::SiteSetup>,
    },
}

/// The host naming the organization of an installation at `issuer`.
fn root_domain(issuer: &Url) -> Result<String, InstallationError> {
    issuer
        .host_str()
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| InstallationError::IssuerHost(issuer.clone()))
}

async fn registered_binding(
    storage: &dyn StorageBackend,
    handle: &sid_core::models::oidc_issuer::IssuerHandle,
) -> Result<(Organization, OidcIssuer), InstallationError> {
    let organization = storage
        .instance_organization()
        .await
        .map_err(store("installation organization"))?
        .ok_or(InstallationError::NotPrepared("organization"))?;
    let issuer = storage
        .oidc_issuer_for(
            sid_core::models::oidc_issuer::IssuerAuthority::Local,
            organization.id,
        )
        .await
        .map_err(store("installation OIDC issuer"))?
        .ok_or(InstallationError::NotPrepared("issuer"))?;
    if issuer.handle != *handle {
        return Err(InstallationError::IssuerMismatch {
            stored: issuer.handle.to_string(),
            registered: handle.to_string(),
        });
    }
    Ok((organization, issuer))
}

/// Record `management`: central management is refused once a local
/// administrator exists, self-management once the installation is centrally
/// managed, which never returns to a local claim.
async fn apply_management(
    storage: &dyn StorageBackend,
    management: Option<Management>,
) -> Result<(), InstallationError> {
    match management {
        Some(Management::Central) => match storage
            .adopt_central_management(
                AuditEntry::system("installation.centrally_managed", "bootstrap_policy").into(),
            )
            .await
            .map_err(store("bootstrap policy"))?
        {
            CentralAdoption::Adopted => {
                tracing::info!("installation recorded centrally managed: it offers no local claim");
                Ok(())
            }
            CentralAdoption::AlreadyCentral => Ok(()),
            CentralAdoption::LocalAdministrator => Err(InstallationError::LocalAdministrator),
        },
        Some(Management::SelfManaged) => {
            if storage
                .bootstrap_policy()
                .await
                .map_err(store("bootstrap policy"))?
                == BootstrapPolicy::CentrallyManaged
            {
                return Err(InstallationError::CentrallyManaged);
            }
            Ok(())
        }
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
