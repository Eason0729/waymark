//! Account transactions; ORM models and connections remain private to persistence.
use super::{Store, entities::*, storage_error};
use crate::authentication::{AuthError, AuthResult};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, EntityTrait, IntoActiveModel, Set, TransactionTrait,
};
use std::collections::BTreeMap;

#[derive(Clone, PartialEq)]
pub(crate) struct Account {
    pub user_id: String,
    pub name: String,
    pub admin: bool,
    pub enabled: bool,
    pub password_hash: String,
    pub revision: i64,
    pub configuration: i64,
    pub totp_secret: Option<Vec<u8>>,
    pub recovery_set: Option<String>,
}
#[derive(Clone, PartialEq)]
pub(crate) struct BrowserSession {
    pub id: String,
    pub user_id: String,
    pub token_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}
#[derive(Clone, PartialEq)]
pub(crate) struct LoginChallengeRecord {
    pub id: String,
    pub user_id: String,
    pub binding_hash: Vec<u8>,
    pub configuration: i64,
    pub expires_at: i64,
    pub attempts: i64,
    pub consumed: bool,
    pub return_url: String,
}
#[derive(Clone, PartialEq)]
pub(crate) struct Enrollment {
    pub id: String,
    pub user_id: String,
    pub secret: Vec<u8>,
    pub configuration: i64,
    pub expires_at: i64,
    pub state: String,
}
#[derive(Clone, PartialEq)]
pub(crate) struct RecoveryCodeRecord {
    pub id: String,
    pub user_id: String,
    pub set_id: String,
    pub code_hash: Vec<u8>,
    pub used: bool,
}
#[derive(Clone, PartialEq)]
pub(crate) struct AcceptedStep {
    pub id: String,
    pub user_id: String,
    pub configuration_id: Vec<u8>,
    pub step: i64,
}
#[derive(Clone, PartialEq)]
pub(crate) struct DashboardMutation {
    pub id: String,
    pub actor_id: String,
    pub input_hash: Vec<u8>,
    pub result: Vec<u8>,
    pub expires_at: i64,
    pub enrollment_id: Option<String>,
    pub recovery_set: Option<String>,
}
#[derive(Default, Clone)]
pub(crate) struct AuthenticationState {
    pub installation_requests: BTreeMap<String, super::InstallationRequest>,
    pub clients: BTreeMap<String, super::Installation>,
    pub authentication_version: i64,
    pub accounts: BTreeMap<String, Account>,
    pub browser_session: BTreeMap<String, BrowserSession>,
    pub login_challenge: BTreeMap<String, LoginChallengeRecord>,
    pub authentication_enrollment: BTreeMap<String, Enrollment>,
    pub recovery_code: BTreeMap<String, RecoveryCodeRecord>,
    pub accepted_totp_step: BTreeMap<String, AcceptedStep>,
    pub dashboard_mutation: BTreeMap<String, DashboardMutation>,
}
impl Store {
    pub(crate) async fn with_authentication<R>(
        &self,
        at: i64,
        action: impl FnOnce(&mut AuthenticationState) -> AuthResult<R>,
    ) -> AuthResult<R> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        // Obtain SQLite write ownership before reading authority, including across service instances.
        tx.execute_unprepared(
            "UPDATE metadata SET value=value WHERE name='authentication_version'",
        )
        .await
        .map_err(storage_error)?;
        let mut state = AuthenticationState::default();
        let revision = metadata::Entity::find_by_id("authentication_version")
            .one(&tx)
            .await
            .map_err(storage_error)?
            .ok_or_else(AuthError::unavailable)?;
        state.authentication_version = revision.value;
        let users = user::Entity::find().all(&tx).await.map_err(storage_error)?;
        let auth = account_authentication::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for a in auth {
            let u = users
                .iter()
                .find(|u| u.id == a.user_id)
                .ok_or_else(AuthError::unavailable)?;
            state.accounts.insert(
                a.user_id.clone(),
                Account {
                    user_id: a.user_id,
                    name: u.name.clone(),
                    admin: u.admin,
                    enabled: u.enabled,
                    password_hash: a.password_hash,
                    revision: a.revision,
                    configuration: a.configuration,
                    totp_secret: a.totp_secret,
                    recovery_set: a.recovery_set,
                },
            );
        }
        let before_browser_session = browser_session::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for value in &before_browser_session {
            state.browser_session.insert(
                value.id.clone(),
                BrowserSession {
                    id: value.id.clone(),
                    user_id: value.user_id.clone(),
                    token_hash: value.token_hash.clone(),
                    created_at: value.created_at,
                    expires_at: value.expires_at,
                    revoked: value.revoked,
                },
            );
        }
        let before_login_challenge = login_challenge::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for value in &before_login_challenge {
            state.login_challenge.insert(
                value.id.clone(),
                LoginChallengeRecord {
                    id: value.id.clone(),
                    user_id: value.user_id.clone(),
                    binding_hash: value.binding_hash.clone(),
                    configuration: value.configuration,
                    expires_at: value.expires_at,
                    attempts: value.attempts,
                    consumed: value.consumed,
                    return_url: value.return_url.clone(),
                },
            );
        }
        let before_authentication_enrollment = authentication_enrollment::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for value in &before_authentication_enrollment {
            state.authentication_enrollment.insert(
                value.id.clone(),
                Enrollment {
                    id: value.id.clone(),
                    user_id: value.user_id.clone(),
                    secret: value.secret.clone(),
                    configuration: value.configuration,
                    expires_at: value.expires_at,
                    state: value.state.clone(),
                },
            );
        }
        let before_recovery_code = recovery_code::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for value in &before_recovery_code {
            state.recovery_code.insert(
                value.id.clone(),
                RecoveryCodeRecord {
                    id: value.id.clone(),
                    user_id: value.user_id.clone(),
                    set_id: value.set_id.clone(),
                    code_hash: value.code_hash.clone(),
                    used: value.used,
                },
            );
        }
        let before_accepted_totp_step = accepted_totp_step::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for value in &before_accepted_totp_step {
            state.accepted_totp_step.insert(
                value.id.clone(),
                AcceptedStep {
                    id: value.id.clone(),
                    user_id: value.user_id.clone(),
                    configuration_id: value.configuration_id.clone(),
                    step: value.step,
                },
            );
        }
        let before_dashboard_mutation = dashboard_mutation::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for value in &before_dashboard_mutation {
            state.dashboard_mutation.insert(
                value.id.clone(),
                DashboardMutation {
                    id: value.id.clone(),
                    actor_id: value.actor_id.clone(),
                    input_hash: value.input_hash.clone(),
                    result: value.result.clone(),
                    expires_at: value.expires_at,
                    enrollment_id: value.enrollment_id.clone(),
                    recovery_set: value.recovery_set.clone(),
                },
            );
        }
        let before_installation_requests = installation_request::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?;
        for value in &before_installation_requests {
            state.installation_requests.insert(
                value.id.clone(),
                super::InstallationRequest {
                    id: value.id.clone(),
                    name: value.name.clone(),
                    token_hash: value.token_hash.clone(),
                    created_at: value.created_at,
                    expires_at: value.expires_at,
                    approve: value.approve,
                    decided_at: value.decided_at,
                    refresh_token_hash: value.refresh_token_hash.clone(),
                    confirmation: value.confirmation.clone(),
                },
            );
        }
        for value in client::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?
        {
            let value = super::mapping::client(value).map_err(storage_error)?;
            state.clients.insert(value.client_id.clone(), value);
        }
        let before_accounts = state.accounts.clone();
        // Remove expired transient and retry records before accepting new work. Retain session
        // inventory and enrollment tombstones for one day after their original deadline.
        state.dashboard_mutation.retain(|_, v| v.expires_at > at);
        state.installation_requests.retain(|_, v| v.expires_at > at);
        state.login_challenge.retain(|_, v| v.expires_at > at);
        state
            .authentication_enrollment
            .retain(|_, v| v.expires_at.saturating_add(86400) > at);
        state
            .browser_session
            .retain(|_, v| v.expires_at.saturating_add(86400) > at);
        state.recovery_code.retain(|_, v| {
            state
                .accounts
                .get(&v.user_id)
                .is_some_and(|a| a.recovery_set.as_ref() == Some(&v.set_id))
        });
        let result = action(&mut state)?;
        if state.authentication_version != revision.value {
            super::save_authentication_version(&tx, state.authentication_version as u64)
                .await
                .map_err(storage_error)?;
        }
        // Application errors roll back. A challenge attempt is an explicit successful
        // counter update carrying a failed proof outcome; other failures cannot commit.
        for (id, a) in &state.accounts {
            if before_accounts.get(id) == Some(a) {
                continue;
            }
            let existing = user::Entity::find_by_id(id)
                .one(&tx)
                .await
                .map_err(storage_error)?;
            let model = user::ActiveModel {
                id: Set(id.clone()),
                name: Set(a.name.clone()),
                admin: Set(a.admin),
                enabled: Set(a.enabled),
            };
            if existing.is_some() {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
            let model = account_authentication::ActiveModel {
                user_id: Set(id.clone()),
                password_hash: Set(a.password_hash.clone()),
                revision: Set(a.revision),
                configuration: Set(a.configuration),
                totp_secret: Set(a.totp_secret.clone()),
                recovery_set: Set(a.recovery_set.clone()),
            };
            if before_accounts.contains_key(id) {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
        }
        for old in &before_browser_session {
            if !state.browser_session.contains_key(&old.id) {
                browser_session::Entity::delete_by_id(&old.id)
                    .exec(&tx)
                    .await
                    .map_err(storage_error)?;
            }
        }
        for (id, value) in state.browser_session {
            let model = browser_session::Model {
                id: value.id,
                user_id: value.user_id,
                token_hash: value.token_hash,
                created_at: value.created_at,
                expires_at: value.expires_at,
                revoked: value.revoked,
            };
            if before_browser_session.iter().any(|old| old == &model) {
                continue;
            }
            let exists = before_browser_session.iter().any(|old| old.id == id);
            let model = model.into_active_model().reset_all();
            if exists {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
        }
        for old in &before_login_challenge {
            if !state.login_challenge.contains_key(&old.id) {
                login_challenge::Entity::delete_by_id(&old.id)
                    .exec(&tx)
                    .await
                    .map_err(storage_error)?;
            }
        }
        for (id, value) in state.login_challenge {
            let model = login_challenge::Model {
                id: value.id,
                user_id: value.user_id,
                binding_hash: value.binding_hash,
                configuration: value.configuration,
                expires_at: value.expires_at,
                attempts: value.attempts,
                consumed: value.consumed,
                return_url: value.return_url.clone(),
            };
            if before_login_challenge.iter().any(|old| old == &model) {
                continue;
            }
            let exists = before_login_challenge.iter().any(|old| old.id == id);
            let model = model.into_active_model().reset_all();
            if exists {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
        }
        for old in &before_authentication_enrollment {
            if !state.authentication_enrollment.contains_key(&old.id) {
                authentication_enrollment::Entity::delete_by_id(&old.id)
                    .exec(&tx)
                    .await
                    .map_err(storage_error)?;
            }
        }
        for (id, value) in state.authentication_enrollment {
            let model = authentication_enrollment::Model {
                id: value.id,
                user_id: value.user_id,
                secret: value.secret,
                configuration: value.configuration,
                expires_at: value.expires_at,
                state: value.state,
            };
            if before_authentication_enrollment
                .iter()
                .any(|old| old == &model)
            {
                continue;
            }
            let exists = before_authentication_enrollment
                .iter()
                .any(|old| old.id == id);
            let model = model.into_active_model().reset_all();
            if exists {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
        }
        for old in &before_recovery_code {
            if !state.recovery_code.contains_key(&old.id) {
                recovery_code::Entity::delete_by_id(&old.id)
                    .exec(&tx)
                    .await
                    .map_err(storage_error)?;
            }
        }
        for (id, value) in state.recovery_code {
            let model = recovery_code::Model {
                id: value.id,
                user_id: value.user_id,
                set_id: value.set_id,
                code_hash: value.code_hash,
                used: value.used,
            };
            if before_recovery_code.iter().any(|old| old == &model) {
                continue;
            }
            let exists = before_recovery_code.iter().any(|old| old.id == id);
            let model = model.into_active_model().reset_all();
            if exists {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
        }
        for old in &before_accepted_totp_step {
            if !state.accepted_totp_step.contains_key(&old.id) {
                accepted_totp_step::Entity::delete_by_id(&old.id)
                    .exec(&tx)
                    .await
                    .map_err(storage_error)?;
            }
        }
        for (id, value) in state.accepted_totp_step {
            let model = accepted_totp_step::Model {
                id: value.id,
                user_id: value.user_id,
                configuration_id: value.configuration_id,
                step: value.step,
            };
            if before_accepted_totp_step.iter().any(|old| old == &model) {
                continue;
            }
            let exists = before_accepted_totp_step.iter().any(|old| old.id == id);
            let model = model.into_active_model().reset_all();
            if exists {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
        }
        for old in &before_dashboard_mutation {
            if !state.dashboard_mutation.contains_key(&old.id) {
                dashboard_mutation::Entity::delete_by_id(&old.id)
                    .exec(&tx)
                    .await
                    .map_err(storage_error)?;
            }
        }
        for (id, value) in state.dashboard_mutation {
            let model = dashboard_mutation::Model {
                id: value.id,
                actor_id: value.actor_id,
                input_hash: value.input_hash,
                result: value.result,
                expires_at: value.expires_at,
                enrollment_id: value.enrollment_id,
                recovery_set: value.recovery_set,
            };
            if before_dashboard_mutation.iter().any(|old| old == &model) {
                continue;
            }
            let exists = before_dashboard_mutation.iter().any(|old| old.id == id);
            let model = model.into_active_model().reset_all();
            if exists {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
        }
        for old in &before_installation_requests {
            if !state.installation_requests.contains_key(&old.id) {
                installation_request::Entity::delete_by_id(&old.id)
                    .exec(&tx)
                    .await
                    .map_err(storage_error)?;
            }
        }
        for value in state.installation_requests.into_values() {
            let old = before_installation_requests
                .iter()
                .find(|old| old.id == value.id);
            if value.confirmation.is_some() && old.is_none_or(|old| old.confirmation.is_none()) {
                let approved = super::Installation {
                    client_id: value.id.clone(),
                    display_name: value.name.clone().ok_or_else(AuthError::unavailable)?,
                    approved_at: Some(
                        std::time::UNIX_EPOCH
                            + std::time::Duration::from_secs(
                                value.decided_at.ok_or_else(AuthError::unavailable)? as u64,
                            ),
                    ),
                    revoked: false,
                };
                let mut model = super::mapping::client_active(&approved, None, None);
                model.refresh_token_hash = Set(Some(
                    value
                        .refresh_token_hash
                        .clone()
                        .ok_or_else(AuthError::unavailable)?,
                ));
                model.insert(&tx).await.map_err(storage_error)?;
            }
            let model = installation_request::Model {
                id: value.id,
                name: value.name,
                token_hash: value.token_hash,
                created_at: value.created_at,
                expires_at: value.expires_at,
                approve: value.approve,
                decided_at: value.decided_at,
                refresh_token_hash: value.refresh_token_hash,
                confirmation: value.confirmation,
            };
            if old == Some(&model) {
                continue;
            }
            let active = model.into_active_model().reset_all();
            if old.is_some() {
                active.update(&tx).await.map_err(storage_error)?;
            } else {
                active.insert(&tx).await.map_err(storage_error)?;
            }
        }
        tx.commit().await.map_err(storage_error)?;
        Ok(result)
    }
}
