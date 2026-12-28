//! The installation as a whole: how it starts and is claimed, the services and
//! transports it serves, repeated operations, replicas and maintenance.

#[path = "../common/mod.rs"]
mod common;

#[path = "../admission_walk.rs"]
mod admission_walk;
#[path = "../browser_only_composition.rs"]
mod browser_only_composition;
#[path = "../client_address_paths.rs"]
mod client_address_paths;
#[path = "../cookie_scope.rs"]
mod cookie_scope;
#[path = "../error_contract.rs"]
mod error_contract;
#[path = "../error_reason_mirror.rs"]
mod error_reason_mirror;
#[path = "../event_stream_grpc_web.rs"]
mod event_stream_grpc_web;
#[path = "../federation_site.rs"]
mod federation_site;
#[path = "../grpc_integration.rs"]
mod grpc_integration;
#[path = "../installation_token_kind.rs"]
mod installation_token_kind;
#[path = "../installation_work_pg.rs"]
mod installation_work_pg;
#[path = "../instance_claim.rs"]
mod instance_claim;
#[path = "../maintenance_admission.rs"]
mod maintenance_admission;
#[path = "../operation_context.rs"]
mod operation_context;
#[path = "../operation_results.rs"]
mod operation_results;
#[path = "../operation_retry_transports.rs"]
mod operation_retry_transports;
#[path = "../served_services.rs"]
mod served_services;
#[path = "../server_start.rs"]
mod server_start;
#[path = "../server_start_coordinode.rs"]
mod server_start_coordinode;
#[path = "../shared_database_replicas.rs"]
mod shared_database_replicas;
#[path = "../site_summary.rs"]
mod site_summary;
#[path = "../suite_membership.rs"]
mod suite_membership;
