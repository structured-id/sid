//! Password registration, change and sign-in with real proofs and the published
//! client. Each test takes minutes of processor time, so CI runs them apart.

#[path = "../common/mod.rs"]
mod common;

#[path = "../packaged_password_client.rs"]
mod packaged_password_client;
#[path = "../zkpp_login.rs"]
mod zkpp_login;
#[path = "../zkpp_password_change.rs"]
mod zkpp_password_change;
