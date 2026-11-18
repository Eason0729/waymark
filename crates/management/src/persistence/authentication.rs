//! Authentication unit of work. `Store::transact_authentication` loads every authentication table
//! into an `AuthenticationSnapshot` inside one SQLite write transaction, lets the caller change
//! the snapshot, then writes back only the rows that differ. An error rolls everything back.
use super::{InstallationRequest, Store, entities::*, storage_error};
use crate::authentication::{AuthError, AuthResult};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    FromQueryResult, IntoActiveModel, PrimaryKeyTrait, Set, Statement, TransactionTrait,
};
use std::collections::BTreeMap;

/// Tombstones of sessions and enrollments are kept this long after their deadline.
const TOMBSTONE_SECONDS: i64 = 86400;

pub(crate) use oauth_access_token::Model as OAuthAccessToken;
pub(crate) use oauth_approval::Model as OAuthApproval;
pub(crate) use oauth_authorization_code::Model as OAuthAuthorizationCode;
pub(crate) use oauth_consent::Model as OAuthConsent;

#[derive(FromQueryResult)]
pub(crate) struct ServiceAuthentication {
    pub name: String,
    pub admin: bool,
    pub expires_at: i64,
    pub label: Option<String>,
    enabled: bool,
}

#[derive(Clone, PartialEq)]
pub(crate) struct Account {
    pub user_id: String,
    pub name: String,
    pub admin: bool,
    pub enabled: bool,
    pub password_hash: String,
    pub revision: i64,
    /// Incremented when the password or factors change; pending proofs bound to an older
    /// generation (login challenges, TOTP enrollments) stop working.
    pub credential_generation: i64,
    pub totp_secret: Option<Vec<u8>>,
    /// Code length of the confirmed TOTP factor: 6 or 8.
    pub totp_digits: u32,
    pub recovery_set: Option<String>,
}
impl Account {
    pub fn uses_recovery_set(&self, set_id: &str) -> bool {
        self.recovery_set.as_deref() == Some(set_id)
    }
}

#[derive(Clone, PartialEq)]
pub(crate) struct BrowserSession {
    pub id: String,
    pub user_id: String,
    /// `waymark_session`: zone-wide, checked by proxies through Interconnect.
    pub token_hash: Vec<u8>,
    /// `waymark_dashboard`: management hostname only, the sole dashboard credential.
    pub dashboard_token_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}
impl BrowserSession {
    pub fn is_valid(&self, at: i64) -> bool {
        !self.revoked && self.expires_at > at
    }
}

#[derive(Clone, PartialEq)]
pub(crate) struct LoginChallengeRecord {
    pub id: String,
    pub user_id: String,
    pub binding_hash: Vec<u8>,
    pub credential_generation: i64,
    pub expires_at: i64,
    pub attempts: i64,
    pub consumed: bool,
    pub return_url: String,
}

/// A TOTP enrollment. `state` is `PENDING` until it is confirmed or cancelled.
#[derive(Clone, PartialEq)]
pub(crate) struct Enrollment {
    pub id: String,
    pub user_id: String,
    pub secret: Vec<u8>,
    pub digits: u32,
    pub credential_generation: i64,
    pub expires_at: i64,
    pub state: String,
}
impl Enrollment {
    pub const PENDING: &str = "pending";
    pub const CONFIRMED: &str = "confirmed";
    pub const CANCELLED: &str = "cancelled";

    pub fn is_pending(&self, at: i64) -> bool {
        self.state == Self::PENDING && self.expires_at > at
    }
}

#[derive(Clone, PartialEq)]
pub(crate) struct RecoveryCode {
    pub id: String,
    pub user_id: String,
    pub set_id: String,
    pub code_hash: Vec<u8>,
    pub used: bool,
}

/// The highest TOTP step accepted for one enrollment, identified by a digest of its secret.
#[derive(Clone, PartialEq)]
pub(crate) struct AcceptedStep {
    pub id: String,
    pub user_id: String,
    pub factor_id: Vec<u8>,
    pub step: i64,
}

/// In-memory copy of the authentication tables, keyed by row ID.
#[derive(Default, Clone)]
pub(crate) struct AuthenticationSnapshot {
    pub accounts: BTreeMap<String, Account>,
    pub browser_sessions: BTreeMap<String, BrowserSession>,
    pub login_challenges: BTreeMap<String, LoginChallengeRecord>,
    pub authentication_enrollments: BTreeMap<String, Enrollment>,
    pub recovery_codes: BTreeMap<String, RecoveryCode>,
    pub accepted_totp_steps: BTreeMap<String, AcceptedStep>,
    pub installation_requests: BTreeMap<String, InstallationRequest>,
    pub oauth_consents: BTreeMap<String, OAuthConsent>,
    pub oauth_approvals: BTreeMap<String, OAuthApproval>,
    pub oauth_authorization_codes: BTreeMap<String, OAuthAuthorizationCode>,
    pub oauth_access_tokens: BTreeMap<String, OAuthAccessToken>,
    /// Read-only: approved installations, by client ID.
    pub clients: BTreeMap<String, super::Installation>,
}

impl AuthenticationSnapshot {
    pub fn account(&self, user_id: &str) -> AuthResult<Account> {
        self.accounts
            .get(user_id)
            .cloned()
            .ok_or_else(|| AuthError::new(404, "user_unknown"))
    }

    pub fn save_account(&mut self, account: Account) {
        self.accounts.insert(account.user_id.clone(), account);
    }

    pub fn enabled_administrator_count(&self) -> usize {
        self.accounts
            .values()
            .filter(|account| account.enabled && account.admin)
            .count()
    }

    pub fn revoke_browser_sessions(&mut self, user_id: &str) {
        for session in self.browser_sessions.values_mut() {
            if session.user_id == user_id {
                session.revoked = true;
            }
        }
    }

    pub fn revoke_oauth_approvals(&mut self, user_id: &str) {
        for approval in self
            .oauth_approvals
            .values_mut()
            .filter(|a| a.user_id == user_id)
        {
            approval.revoked = true;
        }
        self.oauth_consents
            .retain(|_, consent| consent.user_id.as_deref() != Some(user_id));
        let approvals = &self.oauth_approvals;
        self.oauth_access_tokens.retain(|_, token| {
            approvals
                .get(&token.approval_id)
                .is_some_and(|a| !a.revoked)
        });
        self.oauth_authorization_codes
            .retain(|_, code| approvals.get(&code.approval_id).is_some_and(|a| !a.revoked));
    }

    /// Either cookie of a session revokes the whole session. Returns whether it was unrevoked.
    pub fn revoke_browser_session_by_token(&mut self, token_hash: &[u8]) -> bool {
        let mut revoked = false;
        for session in self.browser_sessions.values_mut() {
            if (session.token_hash == token_hash || session.dashboard_token_hash == token_hash)
                && !session.revoked
            {
                session.revoked = true;
                revoked = true;
            }
        }
        revoked
    }

    pub fn consume_login_challenges(&mut self, binding_hash: &[u8]) {
        for challenge in self.login_challenges.values_mut() {
            if challenge.binding_hash == binding_hash {
                challenge.consumed = true;
            }
        }
    }

    pub fn has_pending_enrollment(&self, user_id: &str) -> bool {
        self.authentication_enrollments
            .values()
            .any(|e| e.user_id == user_id && e.state == Enrollment::PENDING)
    }

    pub fn cancel_pending_enrollments(&mut self, user_id: &str) {
        for enrollment in self.authentication_enrollments.values_mut() {
            if enrollment.user_id == user_id && enrollment.state == Enrollment::PENDING {
                enrollment.state = Enrollment::CANCELLED.into();
            }
        }
    }

    /// Remove expired transient and retry records before accepting new work. Session inventory
    /// and enrollment tombstones stay for a day after their deadline; recovery codes stay only
    /// while their set is current.
    fn prune_expired(&mut self, at: i64) {
        self.oauth_access_tokens
            .retain(|_, token| token.expires_at > at);
        self.oauth_consents
            .retain(|_, consent| consent.expires_at > at);
        self.oauth_authorization_codes.retain(|id, code| {
            code.expires_at > at
                || self
                    .oauth_access_tokens
                    .values()
                    .any(|token| token.code_id == *id)
        });
        self.installation_requests.retain(|_, v| v.expires_at > at);
        self.login_challenges.retain(|_, v| v.expires_at > at);
        self.authentication_enrollments
            .retain(|_, v| v.expires_at.saturating_add(TOMBSTONE_SECONDS) > at);
        self.browser_sessions
            .retain(|_, v| v.expires_at.saturating_add(TOMBSTONE_SECONDS) > at);
        let accounts = &self.accounts;
        self.recovery_codes.retain(|_, code| {
            accounts
                .get(&code.user_id)
                .is_some_and(|account| account.uses_recovery_set(&code.set_id))
        });
    }
}

impl Store {
    /// Read the credential and its current account in one SQLite snapshot. A valid browser
    /// session takes precedence if the same credential also matches an OAuth token.
    pub(crate) async fn service_authentication(
        &self,
        hash: Vec<u8>,
        at: i64,
    ) -> AuthResult<ServiceAuthentication> {
        let oauth_id = data_encoding::HEXLOWER.encode(&hash);
        ServiceAuthentication::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "WITH credential AS (
                SELECT user_id, expires_at, NULL AS label
                FROM browser_sessions
                WHERE token_hash = ?1 AND NOT revoked AND expires_at > ?3
                UNION ALL
                SELECT approval.user_id, token.expires_at, approval.label
                FROM oauth_access_tokens AS token
                JOIN oauth_approvals AS approval ON approval.id = token.approval_id
                WHERE token.id = ?2 AND NOT token.revoked AND token.expires_at > ?3
                  AND NOT approval.revoked
                  AND (approval.expires_at IS NULL OR approval.expires_at > ?3)
            )
            SELECT users.username AS name, users.is_admin AS admin,
                   credential.expires_at, credential.label,
                   users.enabled AND account.user_id IS NOT NULL AS enabled
            FROM credential
            JOIN users ON users.id = credential.user_id
            LEFT JOIN account_authentication AS account ON account.user_id = users.id
            ORDER BY credential.label IS NOT NULL
            LIMIT 1",
            [hash.into(), oauth_id.into(), at.into()],
        ))
        .one(&self.db)
        .await
        .map_err(storage_error)?
        .filter(|authentication| authentication.enabled)
        .ok_or_else(|| AuthError::new(401, "token_invalid"))
    }

    /// Run `change` on a snapshot of the authentication tables and commit what it changed.
    /// Application errors roll back. A login challenge attempt is an explicit successful
    /// counter update that carries a failed proof outcome; other failures cannot commit.
    pub(crate) async fn transact_authentication<R>(
        &self,
        at: i64,
        change: impl FnOnce(&mut AuthenticationSnapshot) -> AuthResult<R>,
    ) -> AuthResult<R> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        // Obtain SQLite write ownership before reading authority, including across service instances.
        tx.execute_unprepared("UPDATE metadata SET value=value WHERE name='write_lock'")
            .await
            .map_err(storage_error)?;
        let before = load_snapshot(&tx).await?;
        let mut snapshot = before.clone();
        snapshot.prune_expired(at);
        let result = change(&mut snapshot)?;
        save_snapshot(&tx, &before, snapshot).await?;
        tx.commit().await.map_err(storage_error)?;
        Ok(result)
    }
}

async fn load_snapshot(tx: &DatabaseTransaction) -> AuthResult<AuthenticationSnapshot> {
    Ok(AuthenticationSnapshot {
        accounts: load_accounts(tx).await?,
        browser_sessions: load_rows(tx).await?,
        login_challenges: load_rows(tx).await?,
        authentication_enrollments: load_rows(tx).await?,
        recovery_codes: load_rows(tx).await?,
        accepted_totp_steps: load_rows(tx).await?,
        installation_requests: load_rows(tx).await?,
        oauth_consents: load_rows(tx).await?,
        oauth_approvals: load_rows(tx).await?,
        oauth_authorization_codes: load_rows(tx).await?,
        oauth_access_tokens: load_rows(tx).await?,
        clients: load_clients(tx).await?,
    })
}

/// Insert accounts before their dependent rows; delete accounts after those rows.
async fn save_snapshot(
    tx: &DatabaseTransaction,
    before: &AuthenticationSnapshot,
    after: AuthenticationSnapshot,
) -> AuthResult<()> {
    save_accounts(tx, &before.accounts, &after.accounts).await?;
    sync_rows(tx, &before.browser_sessions, &after.browser_sessions).await?;
    sync_rows(tx, &before.login_challenges, &after.login_challenges).await?;
    sync_rows(
        tx,
        &before.authentication_enrollments,
        &after.authentication_enrollments,
    )
    .await?;
    sync_rows(tx, &before.recovery_codes, &after.recovery_codes).await?;
    sync_rows(tx, &before.accepted_totp_steps, &after.accepted_totp_steps).await?;
    sync_rows(tx, &before.oauth_approvals, &after.oauth_approvals).await?;
    sync_rows(tx, &before.oauth_consents, &after.oauth_consents).await?;
    sync_rows(
        tx,
        &before.oauth_authorization_codes,
        &after.oauth_authorization_codes,
    )
    .await?;
    sync_rows(tx, &before.oauth_access_tokens, &after.oauth_access_tokens).await?;
    save_installation_requests(
        tx,
        &before.installation_requests,
        &after.installation_requests,
    )
    .await?;
    delete_accounts(tx, &before.accounts, &after.accounts).await
}

async fn load_accounts(tx: &DatabaseTransaction) -> AuthResult<BTreeMap<String, Account>> {
    let users = user::Entity::find().all(tx).await.map_err(storage_error)?;
    let credentials = account_authentication::Entity::find()
        .all(tx)
        .await
        .map_err(storage_error)?;
    credentials
        .into_iter()
        .map(|credential| {
            let user = users
                .iter()
                .find(|user| user.id == credential.user_id)
                .ok_or_else(AuthError::unavailable)?;
            let account = Account {
                user_id: credential.user_id,
                name: user.name.clone(),
                admin: user.admin,
                enabled: user.enabled,
                password_hash: credential.password_hash,
                revision: credential.revision,
                credential_generation: credential.configuration,
                totp_secret: credential.totp_secret,
                totp_digits: credential.totp_digits,
                recovery_set: credential.recovery_set,
            };
            Ok((account.user_id.clone(), account))
        })
        .collect()
}

async fn load_clients(
    tx: &DatabaseTransaction,
) -> AuthResult<BTreeMap<String, super::Installation>> {
    let models = client::Entity::find()
        .all(tx)
        .await
        .map_err(storage_error)?;
    models
        .into_iter()
        .map(|model| {
            let client = super::mapping::client(model).map_err(storage_error)?;
            Ok((client.client_id.clone(), client))
        })
        .collect()
}

/// Insert and update accounts across `users` and `account_authentication`.
async fn save_accounts(
    tx: &DatabaseTransaction,
    before: &BTreeMap<String, Account>,
    after: &BTreeMap<String, Account>,
) -> AuthResult<()> {
    for (id, account) in after {
        if before.get(id) == Some(account) {
            continue;
        }
        let exists = before.contains_key(id);
        let user_exists = user::Entity::find_by_id(id)
            .one(tx)
            .await
            .map_err(storage_error)?
            .is_some();
        let user = user::ActiveModel {
            id: Set(id.clone()),
            name: Set(account.name.clone()),
            admin: Set(account.admin),
            enabled: Set(account.enabled),
        };
        upsert(tx, user, user_exists).await?;
        let credential = account_authentication::ActiveModel {
            user_id: Set(id.clone()),
            password_hash: Set(account.password_hash.clone()),
            revision: Set(account.revision),
            configuration: Set(account.credential_generation),
            totp_secret: Set(account.totp_secret.clone()),
            totp_digits: Set(account.totp_digits),
            recovery_set: Set(account.recovery_set.clone()),
        };
        upsert(tx, credential, exists).await?;
    }
    Ok(())
}

async fn delete_accounts(
    tx: &DatabaseTransaction,
    before: &BTreeMap<String, Account>,
    after: &BTreeMap<String, Account>,
) -> AuthResult<()> {
    for id in before.keys().filter(|id| !after.contains_key(*id)) {
        account_authentication::Entity::delete_by_id(id.clone())
            .exec(tx)
            .await
            .map_err(storage_error)?;
        user::Entity::delete_by_id(id.clone())
            .exec(tx)
            .await
            .map_err(storage_error)?;
    }
    Ok(())
}

/// A newly confirmed installation request also creates its client.
async fn save_installation_requests(
    tx: &DatabaseTransaction,
    before: &BTreeMap<String, InstallationRequest>,
    after: &BTreeMap<String, InstallationRequest>,
) -> AuthResult<()> {
    let newly_confirmed = after.values().filter(|request| {
        request.confirmation.is_some()
            && before
                .get(&request.id)
                .is_none_or(|old| old.confirmation.is_none())
    });
    for request in newly_confirmed {
        insert_approved_client(tx, request).await?;
    }
    sync_rows(tx, before, after).await
}

async fn insert_approved_client(
    tx: &DatabaseTransaction,
    request: &InstallationRequest,
) -> AuthResult<()> {
    let decided_at = request.decided_at.ok_or_else(AuthError::unavailable)?;
    let approved = super::Installation {
        client_id: request.id.clone(),
        display_name: request.name.clone().ok_or_else(AuthError::unavailable)?,
        approved_at: Some(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(decided_at as u64),
        ),
        revoked: false,
    };
    let refresh_token_hash = request
        .refresh_token_hash
        .clone()
        .ok_or_else(AuthError::unavailable)?;
    let mut model = super::mapping::client_active(&approved, None, None);
    model.refresh_token_hash = Set(Some(refresh_token_hash));
    model.insert(tx).await.map_err(storage_error)?;
    Ok(())
}

/// A snapshot record stored as exactly one row of `Entity`, keyed by a string ID.
trait SnapshotRow: Clone + PartialEq + Sized {
    type Entity: EntityTrait;
    fn id(&self) -> &str;
    fn from_model(model: <Self::Entity as EntityTrait>::Model) -> Self;
    fn into_model(self) -> <Self::Entity as EntityTrait>::Model;
}

// OAuth's application records use the relational model directly; no duplicate field mapping.
macro_rules! oauth_snapshot_row {
    ($record:ty, $entity:ident) => {
        impl SnapshotRow for $record {
            type Entity = $entity::Entity;
            fn id(&self) -> &str {
                &self.id
            }
            fn from_model(model: <Self::Entity as EntityTrait>::Model) -> Self {
                model
            }
            fn into_model(self) -> <Self::Entity as EntityTrait>::Model {
                self
            }
        }
    };
}
oauth_snapshot_row!(OAuthConsent, oauth_consent);
oauth_snapshot_row!(OAuthApproval, oauth_approval);
oauth_snapshot_row!(OAuthAuthorizationCode, oauth_authorization_code);
oauth_snapshot_row!(OAuthAccessToken, oauth_access_token);

async fn load_rows<R: SnapshotRow>(tx: &DatabaseTransaction) -> AuthResult<BTreeMap<String, R>> {
    let models = R::Entity::find().all(tx).await.map_err(storage_error)?;
    Ok(models
        .into_iter()
        .map(R::from_model)
        .map(|row| (row.id().to_owned(), row))
        .collect())
}

/// Delete removed rows, then update changed rows and insert new ones.
async fn sync_rows<R>(
    tx: &DatabaseTransaction,
    before: &BTreeMap<String, R>,
    after: &BTreeMap<String, R>,
) -> AuthResult<()>
where
    R: SnapshotRow,
    <<R::Entity as EntityTrait>::PrimaryKey as PrimaryKeyTrait>::ValueType: From<String>,
    <R::Entity as EntityTrait>::Model: IntoActiveModel<<R::Entity as EntityTrait>::ActiveModel>,
    <R::Entity as EntityTrait>::ActiveModel: Send,
{
    for id in before.keys().filter(|id| !after.contains_key(*id)) {
        R::Entity::delete_by_id(id.clone())
            .exec(tx)
            .await
            .map_err(storage_error)?;
    }
    for exists in [true, false] {
        for (_id, row) in after
            .iter()
            .filter(|(id, row)| before.contains_key(*id) == exists && before.get(*id) != Some(*row))
        {
            let model = row.clone().into_model().into_active_model().reset_all();
            upsert(tx, model, exists).await?;
        }
    }
    Ok(())
}

async fn upsert<A>(tx: &DatabaseTransaction, model: A, exists: bool) -> AuthResult<()>
where
    A: ActiveModelTrait + sea_orm::ActiveModelBehavior + Send,
    <A::Entity as EntityTrait>::Model: IntoActiveModel<A>,
{
    if exists {
        model.update(tx).await.map_err(storage_error)?;
    } else {
        model.insert(tx).await.map_err(storage_error)?;
    }
    Ok(())
}

/// Implement `SnapshotRow` for a record whose fields map one-to-one onto its entity's columns.
macro_rules! snapshot_row {
    ($record:ty, $entity:ident, { $($field:ident <=> $column:ident),* $(,)? }) => {
        impl SnapshotRow for $record {
            type Entity = $entity::Entity;
            fn id(&self) -> &str {
                &self.id
            }
            fn from_model(model: $entity::Model) -> Self {
                Self { $($field: model.$column),* }
            }
            fn into_model(self) -> $entity::Model {
                $entity::Model { $($column: self.$field),* }
            }
        }
    };
}

snapshot_row!(BrowserSession, browser_session, {
    id <=> id, user_id <=> user_id, token_hash <=> token_hash,
    dashboard_token_hash <=> dashboard_token_hash, created_at <=> created_at, expires_at <=> expires_at, revoked <=> revoked,
});
snapshot_row!(LoginChallengeRecord, login_challenge, {
    id <=> id, user_id <=> user_id, binding_hash <=> binding_hash,
    credential_generation <=> configuration, expires_at <=> expires_at,
    attempts <=> attempts, consumed <=> consumed, return_url <=> return_url,
});
snapshot_row!(Enrollment, authentication_enrollment, {
    id <=> id, user_id <=> user_id, secret <=> secret, digits <=> digits,
    credential_generation <=> configuration, expires_at <=> expires_at, state <=> state,
});
snapshot_row!(RecoveryCode, recovery_code, {
    id <=> id, user_id <=> user_id, set_id <=> set_id, code_hash <=> code_hash, used <=> used,
});
snapshot_row!(AcceptedStep, accepted_totp_step, {
    id <=> id, user_id <=> user_id, factor_id <=> configuration_id, step <=> step,
});
snapshot_row!(InstallationRequest, installation_request, {
    id <=> id, name <=> name, token_hash <=> token_hash, created_at <=> created_at,
    expires_at <=> expires_at, approve <=> approve, decided_at <=> decided_at,
    refresh_token_hash <=> refresh_token_hash, confirmation <=> confirmation,
});
