//! Authentication queries. A write runs in one `BEGIN IMMEDIATE` transaction that first removes
//! expired rows; dropping an `AuthTx` without `commit` rolls it back.
use super::{Installation, Store, entities::*, storage_error};
use crate::management::authentication::{AuthError, AuthResult, ErrorKind};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    ExprTrait, FromQueryResult, IntoActiveModel, PaginatorTrait, QueryFilter, Set, Statement,
    sea_query::{Expr, Query},
};
use subtle::ConstantTimeEq;

/// Tombstones of sessions and TOTP enrollments are kept this long after their deadline.
const TOMBSTONE_SECONDS: i64 = 86400;

pub(crate) use browser_session::Model as BrowserSession;
pub(crate) use installation_request::Model as InstallationRequest;
pub(crate) use login_challenge::Model as LoginChallengeRecord;
pub(crate) use oauth_access_token::Model as OAuthAccessToken;
pub(crate) use oauth_approval::Model as OAuthApproval;
pub(crate) use oauth_authorization_code::Model as OAuthAuthorizationCode;
pub(crate) use oauth_consent::Model as OAuthConsent;
pub(crate) use totp_enrollment::Model as TotpEnrollmentRecord;

#[derive(FromQueryResult)]
pub(crate) struct ServiceAuthentication {
    pub name: String,
    pub admin: bool,
    pub expires_at: i64,
    pub label: Option<String>,
    enabled: bool,
}

/// A user and its credentials, stored in `users` and `account_authentication`.
#[derive(Clone)]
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
    fn from_models(user: user::Model, credential: account_authentication::Model) -> Self {
        Self {
            user_id: user.id,
            name: user.name,
            admin: user.admin,
            enabled: user.enabled,
            password_hash: credential.password_hash,
            revision: credential.revision,
            credential_generation: credential.credential_generation,
            totp_secret: credential.totp_secret,
            totp_digits: credential.totp_digits,
            recovery_set: credential.recovery_set,
        }
    }
    fn models(&self) -> (user::ActiveModel, account_authentication::ActiveModel) {
        let user = user::ActiveModel {
            id: Set(self.user_id.clone()),
            name: Set(self.name.clone()),
            admin: Set(self.admin),
            enabled: Set(self.enabled),
        };
        let credential = account_authentication::ActiveModel {
            user_id: Set(self.user_id.clone()),
            password_hash: Set(self.password_hash.clone()),
            revision: Set(self.revision),
            credential_generation: Set(self.credential_generation),
            totp_secret: Set(self.totp_secret.clone()),
            totp_digits: Set(self.totp_digits),
            recovery_set: Set(self.recovery_set.clone()),
        };
        (user, credential)
    }
}

impl BrowserSession {
    pub fn is_valid(&self, at: i64) -> bool {
        !self.revoked && self.expires_at > at
    }
}

/// A TOTP enrollment. `state` is `PENDING` until it is confirmed or cancelled.
impl TotpEnrollmentRecord {
    pub const PENDING: &str = "pending";
    pub const CONFIRMED: &str = "confirmed";
    pub const CANCELLED: &str = "cancelled";

    pub fn is_pending(&self, at: i64) -> bool {
        self.state == Self::PENDING && self.expires_at > at
    }
}

pub(crate) struct AuthTx(DatabaseTransaction);

/// Tables whose size `AuthenticationPolicy::maximum_records` limits.
pub(crate) enum Table {
    Accounts,
    BrowserSessions,
    LoginChallenges,
    TotpEnrollments,
    InstallationRequests,
    OAuthConsents,
    OAuthApprovals,
    OAuthAuthorizationCodes,
    OAuthAccessTokens,
}

impl Store {
    /// Read authentication tables in one SQLite snapshot.
    pub(crate) async fn read_authentication(&self) -> AuthResult<AuthTx> {
        Ok(AuthTx(self.begin_read().await?))
    }

    /// Begin an authentication write and remove expired rows before accepting new work.
    pub(crate) async fn write_authentication(&self, at: i64) -> AuthResult<AuthTx> {
        let tx = AuthTx(self.begin_write().await?);
        tx.prune_expired(at).await?;
        Ok(tx)
    }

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
        .ok_or_else(|| AuthError::new(ErrorKind::Unauthenticated, "token_invalid"))
    }
}

fn failed(cause: sea_orm::DbErr) -> AuthError {
    storage_error(cause).into()
}

/// Insert a full row.
async fn insert<M, A>(tx: &DatabaseTransaction, model: M) -> AuthResult<()>
where
    M: IntoActiveModel<A>,
    A: ActiveModelTrait + sea_orm::ActiveModelBehavior + Send,
    <A::Entity as EntityTrait>::Model: IntoActiveModel<A>,
{
    model
        .into_active_model()
        .reset_all()
        .insert(tx)
        .await
        .map_err(failed)?;
    Ok(())
}

/// Replace every column of an existing row.
async fn update<M, A>(tx: &DatabaseTransaction, model: M) -> AuthResult<()>
where
    M: IntoActiveModel<A>,
    A: ActiveModelTrait + sea_orm::ActiveModelBehavior + Send,
    <A::Entity as EntityTrait>::Model: IntoActiveModel<A>,
{
    model
        .into_active_model()
        .reset_all()
        .update(tx)
        .await
        .map_err(failed)?;
    Ok(())
}

impl AuthTx {
    pub(crate) async fn commit(self) -> AuthResult<()> {
        self.0.commit().await.map_err(failed)
    }

    /// Session inventory and enrollment tombstones stay for a day after their deadline;
    /// recovery codes stay only while their set is current.
    async fn prune_expired(&self, at: i64) -> AuthResult<()> {
        let tombstone = at.saturating_sub(TOMBSTONE_SECONDS);
        for (sql, at) in [
            ("DELETE FROM oauth_access_tokens WHERE expires_at <= ?", at),
            ("DELETE FROM oauth_consents WHERE expires_at <= ?", at),
            (
                "DELETE FROM oauth_authorization_codes WHERE expires_at <= ?
                 AND id NOT IN (SELECT code_id FROM oauth_access_tokens)",
                at,
            ),
            (
                "DELETE FROM installation_requests WHERE expires_at <= ?",
                at,
            ),
            ("DELETE FROM login_challenges WHERE expires_at <= ?", at),
            (
                "DELETE FROM authentication_enrollments WHERE expires_at <= ?",
                tombstone,
            ),
            (
                "DELETE FROM browser_sessions WHERE expires_at <= ?",
                tombstone,
            ),
        ] {
            self.0
                .execute_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    sql,
                    [at.into()],
                ))
                .await
                .map_err(failed)?;
        }
        self.0
            .execute_unprepared(
                "DELETE FROM recovery_codes WHERE NOT EXISTS (
                    SELECT 1 FROM account_authentication AS account
                    WHERE account.user_id = recovery_codes.user_id
                      AND account.recovery_set = recovery_codes.set_id)",
            )
            .await
            .map_err(failed)?;
        Ok(())
    }

    /// Whether `table` has reached `maximum` rows.
    pub(crate) async fn full(&self, table: Table, maximum: usize) -> AuthResult<bool> {
        let name = match table {
            Table::Accounts => "account_authentication",
            Table::BrowserSessions => "browser_sessions",
            Table::LoginChallenges => "login_challenges",
            Table::TotpEnrollments => "authentication_enrollments",
            Table::InstallationRequests => "installation_requests",
            Table::OAuthConsents => "oauth_consents",
            Table::OAuthApprovals => "oauth_approvals",
            Table::OAuthAuthorizationCodes => "oauth_authorization_codes",
            Table::OAuthAccessTokens => "oauth_access_tokens",
        };
        let row = self
            .0
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                format!("SELECT COUNT(*) AS count FROM {name}"),
            ))
            .await
            .map_err(failed)?
            .ok_or_else(|| storage_error("row count missing"))?;
        let count: i64 = row.try_get("", "count").map_err(failed)?;
        Ok(count >= maximum as i64)
    }

    // Accounts.

    pub(crate) async fn account(&self, user_id: &str) -> AuthResult<Option<Account>> {
        let Some(credential) = account_authentication::Entity::find_by_id(user_id)
            .one(&self.0)
            .await
            .map_err(failed)?
        else {
            return Ok(None);
        };
        let user = user::Entity::find_by_id(user_id)
            .one(&self.0)
            .await
            .map_err(failed)?
            .ok_or_else(|| storage_error("user missing for its credentials"))?;
        Ok(Some(Account::from_models(user, credential)))
    }

    pub(crate) async fn existing_account(&self, user_id: &str) -> AuthResult<Account> {
        self.account(user_id)
            .await?
            .ok_or_else(|| AuthError::new(ErrorKind::NotFound, "user_unknown"))
    }

    pub(crate) async fn account_by_name(&self, name: &str) -> AuthResult<Option<Account>> {
        let Some(user) = user::Entity::find()
            .filter(user::Column::Name.eq(name))
            .one(&self.0)
            .await
            .map_err(failed)?
        else {
            return Ok(None);
        };
        self.account(&user.id).await
    }

    pub(crate) async fn accounts(&self) -> AuthResult<Vec<Account>> {
        let mut users: std::collections::HashMap<_, _> = user::Entity::find()
            .all(&self.0)
            .await
            .map_err(failed)?
            .into_iter()
            .map(|user| (user.id.clone(), user))
            .collect();
        let credentials = account_authentication::Entity::find()
            .all(&self.0)
            .await
            .map_err(failed)?;
        credentials
            .into_iter()
            .map(|credential| {
                let user = users
                    .remove(&credential.user_id)
                    .ok_or_else(|| storage_error("user missing for its credentials"))?;
                Ok(Account::from_models(user, credential))
            })
            .collect()
    }

    pub(crate) async fn name_taken(&self, name: &str) -> AuthResult<bool> {
        Ok(user::Entity::find()
            .filter(user::Column::Name.eq(name))
            .count(&self.0)
            .await
            .map_err(failed)?
            > 0)
    }

    pub(crate) async fn enabled_administrator_count(&self) -> AuthResult<u64> {
        user::Entity::find()
            .filter(user::Column::Enabled.eq(true))
            .filter(user::Column::Admin.eq(true))
            .filter(
                user::Column::Id.in_subquery(
                    Query::select()
                        .column(account_authentication::Column::UserId)
                        .from(account_authentication::Entity)
                        .to_owned(),
                ),
            )
            .count(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn insert_account(&self, account: &Account) -> AuthResult<()> {
        let (user, credential) = account.models();
        user.insert(&self.0).await.map_err(failed)?;
        credential.insert(&self.0).await.map_err(failed)?;
        Ok(())
    }

    pub(crate) async fn save_account(&self, account: &Account) -> AuthResult<()> {
        let (user, credential) = account.models();
        user.update(&self.0).await.map_err(failed)?;
        credential.update(&self.0).await.map_err(failed)?;
        Ok(())
    }

    /// Delete the account and every row that belongs to it.
    pub(crate) async fn delete_account(&self, user_id: &str) -> AuthResult<()> {
        self.revoke_oauth_approvals(user_id).await?;
        for sql in [
            "DELETE FROM oauth_approvals WHERE user_id = ?",
            "DELETE FROM browser_sessions WHERE user_id = ?",
            "DELETE FROM login_challenges WHERE user_id = ?",
            "DELETE FROM authentication_enrollments WHERE user_id = ?",
            "DELETE FROM recovery_codes WHERE user_id = ?",
            "DELETE FROM accepted_totp_steps WHERE user_id = ?",
            "DELETE FROM account_authentication WHERE user_id = ?",
            "DELETE FROM users WHERE id = ?",
        ] {
            self.execute(sql, user_id).await?;
        }
        Ok(())
    }

    async fn execute(&self, sql: &str, value: impl Into<sea_orm::Value>) -> AuthResult<u64> {
        let result = self
            .0
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                sql,
                [value.into()],
            ))
            .await
            .map_err(failed)?;
        Ok(result.rows_affected())
    }

    // Browser sessions and login challenges.

    /// The enabled account that owns an unrevoked, unexpired `waymark_dashboard` token digest.
    pub(crate) async fn dashboard_account(
        &self,
        dashboard_token_hash: &[u8],
        at: i64,
    ) -> AuthResult<Option<Account>> {
        let Some(session) = browser_session::Entity::find()
            .filter(browser_session::Column::DashboardTokenHash.eq(dashboard_token_hash.to_vec()))
            .one(&self.0)
            .await
            .map_err(failed)?
            .filter(|session| session.is_valid(at))
        else {
            return Ok(None);
        };
        Ok(self
            .account(&session.user_id)
            .await?
            .filter(|account| account.enabled))
    }

    pub(crate) async fn insert_browser_session(&self, session: BrowserSession) -> AuthResult<()> {
        insert(&self.0, session).await
    }

    pub(crate) async fn browser_sessions(&self, user_id: &str) -> AuthResult<Vec<BrowserSession>> {
        browser_session::Entity::find()
            .filter(browser_session::Column::UserId.eq(user_id))
            .all(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn browser_session(&self, id: &str) -> AuthResult<Option<BrowserSession>> {
        browser_session::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn revoke_browser_session(&self, id: &str) -> AuthResult<()> {
        self.execute("UPDATE browser_sessions SET revoked = 1 WHERE id = ?", id)
            .await
            .map(drop)
    }

    pub(crate) async fn revoke_browser_sessions(&self, user_id: &str) -> AuthResult<()> {
        self.execute(
            "UPDATE browser_sessions SET revoked = 1 WHERE user_id = ?",
            user_id,
        )
        .await
        .map(drop)
    }

    /// Either cookie of a session revokes the whole session.
    pub(crate) async fn revoke_browser_session_by_token(&self, hash: &[u8]) -> AuthResult<()> {
        browser_session::Entity::update_many()
            .col_expr(browser_session::Column::Revoked, Expr::value(true))
            .filter(
                browser_session::Column::TokenHash
                    .eq(hash.to_vec())
                    .or(browser_session::Column::DashboardTokenHash.eq(hash.to_vec())),
            )
            .exec(&self.0)
            .await
            .map_err(failed)?;
        Ok(())
    }

    pub(crate) async fn insert_login_challenge(
        &self,
        challenge: LoginChallengeRecord,
    ) -> AuthResult<()> {
        insert(&self.0, challenge).await
    }

    pub(crate) async fn login_challenge(
        &self,
        id: &str,
    ) -> AuthResult<Option<LoginChallengeRecord>> {
        login_challenge::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn save_login_challenge(
        &self,
        challenge: LoginChallengeRecord,
    ) -> AuthResult<()> {
        update(&self.0, challenge).await
    }

    pub(crate) async fn consume_login_challenges(&self, binding_hash: &[u8]) -> AuthResult<()> {
        self.execute(
            "UPDATE login_challenges SET consumed = 1 WHERE binding_hash = ?",
            binding_hash.to_vec(),
        )
        .await
        .map(drop)
    }

    // Second factors.

    /// Record `step` as the highest accepted TOTP step of this factor. Returns false if the
    /// factor already accepted this or a later step.
    pub(crate) async fn accept_totp_step(
        &self,
        user_id: &str,
        factor_id: Vec<u8>,
        step: i64,
    ) -> AuthResult<bool> {
        let previous = accepted_totp_step::Entity::find()
            .filter(accepted_totp_step::Column::UserId.eq(user_id))
            .filter(accepted_totp_step::Column::FactorId.eq(factor_id.clone()))
            .one(&self.0)
            .await
            .map_err(failed)?;
        match previous {
            Some(previous) if step <= previous.step => Ok(false),
            Some(mut previous) => {
                previous.step = step;
                update(&self.0, previous).await.map(|()| true)
            }
            None => {
                let accepted = accepted_totp_step::Model {
                    id: crate::management::application::new_id(),
                    user_id: user_id.to_owned(),
                    factor_id,
                    step,
                };
                insert(&self.0, accepted).await.map(|()| true)
            }
        }
    }

    pub(crate) async fn delete_accepted_totp_steps(&self, user_id: &str) -> AuthResult<()> {
        self.execute("DELETE FROM accepted_totp_steps WHERE user_id = ?", user_id)
            .await
            .map(drop)
    }

    fn current_recovery_codes(account: &Account) -> sea_orm::Select<recovery_code::Entity> {
        recovery_code::Entity::find()
            .filter(recovery_code::Column::UserId.eq(&account.user_id))
            .filter(recovery_code::Column::SetId.eq(account.recovery_set.clone()))
            .filter(recovery_code::Column::Used.eq(false))
    }

    pub(crate) async fn recovery_codes_remaining(&self, account: &Account) -> AuthResult<usize> {
        if account.recovery_set.is_none() {
            return Ok(0);
        }
        let count = Self::current_recovery_codes(account)
            .count(&self.0)
            .await
            .map_err(failed)?;
        Ok(count as usize)
    }

    /// Mark an unused code of the account's current set used. Returns whether one matched.
    pub(crate) async fn consume_recovery_code(
        &self,
        account: &Account,
        code_hash: &[u8],
    ) -> AuthResult<bool> {
        if account.recovery_set.is_none() {
            return Ok(false);
        }
        let codes = Self::current_recovery_codes(account)
            .all(&self.0)
            .await
            .map_err(failed)?;
        let Some(mut code) = codes
            .into_iter()
            .find(|code| bool::from(code.code_hash.ct_eq(code_hash)))
        else {
            return Ok(false);
        };
        code.used = true;
        update(&self.0, code).await.map(|()| true)
    }

    pub(crate) async fn insert_recovery_code(
        &self,
        user_id: &str,
        set_id: &str,
        code_hash: Vec<u8>,
    ) -> AuthResult<()> {
        let code = recovery_code::Model {
            id: crate::management::application::new_id(),
            user_id: user_id.to_owned(),
            set_id: set_id.to_owned(),
            code_hash,
            used: false,
        };
        insert(&self.0, code).await
    }

    pub(crate) async fn totp_enrollment(
        &self,
        id: &str,
    ) -> AuthResult<Option<TotpEnrollmentRecord>> {
        totp_enrollment::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn insert_totp_enrollment(
        &self,
        enrollment: TotpEnrollmentRecord,
    ) -> AuthResult<()> {
        insert(&self.0, enrollment).await
    }

    pub(crate) async fn set_totp_enrollment_state(&self, id: &str, state: &str) -> AuthResult<()> {
        totp_enrollment::Entity::update_many()
            .col_expr(totp_enrollment::Column::State, Expr::value(state))
            .filter(totp_enrollment::Column::Id.eq(id))
            .exec(&self.0)
            .await
            .map_err(failed)?;
        Ok(())
    }

    /// Cancel pending TOTP enrollments. Returns whether any was pending.
    pub(crate) async fn cancel_pending_totp_enrollments(&self, user_id: &str) -> AuthResult<bool> {
        let result = totp_enrollment::Entity::update_many()
            .col_expr(
                totp_enrollment::Column::State,
                Expr::value(TotpEnrollmentRecord::CANCELLED),
            )
            .filter(totp_enrollment::Column::UserId.eq(user_id))
            .filter(totp_enrollment::Column::State.eq(TotpEnrollmentRecord::PENDING))
            .exec(&self.0)
            .await
            .map_err(failed)?;
        Ok(result.rows_affected > 0)
    }

    // Installations.

    pub(crate) async fn insert_installation_request(
        &self,
        request: InstallationRequest,
    ) -> AuthResult<()> {
        insert(&self.0, request).await
    }

    pub(crate) async fn installation_request(
        &self,
        id: &str,
    ) -> AuthResult<Option<InstallationRequest>> {
        installation_request::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn installation_request_by_token(
        &self,
        token_hash: &[u8],
    ) -> AuthResult<Option<InstallationRequest>> {
        installation_request::Entity::find()
            .filter(installation_request::Column::TokenHash.eq(token_hash.to_vec()))
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn installation_requests(&self) -> AuthResult<Vec<InstallationRequest>> {
        installation_request::Entity::find()
            .all(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn save_installation_request(
        &self,
        request: InstallationRequest,
    ) -> AuthResult<()> {
        update(&self.0, request).await
    }

    /// Store the sealed confirmation and create the approved installation record.
    pub(crate) async fn confirm_installation_request(
        &self,
        mut request: InstallationRequest,
        refresh_token_hash: Vec<u8>,
        confirmation: Vec<u8>,
    ) -> AuthResult<()> {
        let decided_at = request
            .decided_at
            .ok_or_else(|| storage_error("installation request undecided"))?;
        let approved = Installation {
            id: request.id.clone(),
            display_name: request
                .name
                .clone()
                .ok_or_else(|| storage_error("installation request unnamed"))?,
            approved_at: Some(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(decided_at as u64),
            ),
            revoked: false,
        };
        let mut installation = super::mapping::installation_active(&approved, None, None);
        installation.refresh_token_hash = Set(Some(refresh_token_hash.clone()));
        installation.insert(&self.0).await.map_err(failed)?;
        request.refresh_token_hash = Some(refresh_token_hash);
        request.confirmation = Some(confirmation);
        update(&self.0, request).await
    }

    pub(crate) async fn installation(&self, id: &str) -> AuthResult<Option<Installation>> {
        let model = installation::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)?;
        model
            .map(|model| super::mapping::installation(model).map_err(failed))
            .transpose()
    }

    pub(crate) async fn installations(&self) -> AuthResult<Vec<Installation>> {
        let models = installation::Entity::find()
            .all(&self.0)
            .await
            .map_err(failed)?;
        models
            .into_iter()
            .map(|model| super::mapping::installation(model).map_err(failed))
            .collect()
    }

    // OAuth.

    pub(crate) async fn insert_oauth_consent(&self, consent: OAuthConsent) -> AuthResult<()> {
        insert(&self.0, consent).await
    }

    pub(crate) async fn oauth_consent(&self, id: &str) -> AuthResult<Option<OAuthConsent>> {
        oauth_consent::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn save_oauth_consent(&self, consent: OAuthConsent) -> AuthResult<()> {
        update(&self.0, consent).await
    }

    pub(crate) async fn oauth_approval(&self, id: &str) -> AuthResult<Option<OAuthApproval>> {
        oauth_approval::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn oauth_approvals(&self) -> AuthResult<Vec<OAuthApproval>> {
        oauth_approval::Entity::find()
            .all(&self.0)
            .await
            .map_err(failed)
    }

    /// The unrevoked approval of this client, user and service label.
    pub(crate) async fn active_oauth_approval(
        &self,
        client_id: &str,
        user_id: &str,
        label: &str,
    ) -> AuthResult<Option<OAuthApproval>> {
        oauth_approval::Entity::find()
            .filter(oauth_approval::Column::ClientId.eq(client_id))
            .filter(oauth_approval::Column::UserId.eq(user_id))
            .filter(oauth_approval::Column::Label.eq(label))
            .filter(oauth_approval::Column::Revoked.eq(false))
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn insert_oauth_approval(&self, approval: OAuthApproval) -> AuthResult<()> {
        insert(&self.0, approval).await
    }

    /// Revoke an approval; its unredeemed authorization codes are deleted.
    pub(crate) async fn revoke_oauth_approval(&self, id: &str) -> AuthResult<()> {
        self.execute("UPDATE oauth_approvals SET revoked = 1 WHERE id = ?", id)
            .await?;
        self.execute(
            "DELETE FROM oauth_authorization_codes WHERE approval_id = ?",
            id,
        )
        .await
        .map(drop)
    }

    /// Revoke the user's approvals, delete their tokens and codes, and the user's consents.
    pub(crate) async fn revoke_oauth_approvals(&self, user_id: &str) -> AuthResult<()> {
        for sql in [
            "DELETE FROM oauth_access_tokens WHERE approval_id IN
                (SELECT id FROM oauth_approvals WHERE user_id = ?)",
            "DELETE FROM oauth_authorization_codes WHERE approval_id IN
                (SELECT id FROM oauth_approvals WHERE user_id = ?)",
            "UPDATE oauth_approvals SET revoked = 1 WHERE user_id = ?",
            "DELETE FROM oauth_consents WHERE user_id = ?",
        ] {
            self.execute(sql, user_id).await?;
        }
        Ok(())
    }

    pub(crate) async fn oauth_authorization_code(
        &self,
        id: &str,
    ) -> AuthResult<Option<OAuthAuthorizationCode>> {
        oauth_authorization_code::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(failed)
    }

    pub(crate) async fn insert_oauth_authorization_code(
        &self,
        code: OAuthAuthorizationCode,
    ) -> AuthResult<()> {
        insert(&self.0, code).await
    }

    pub(crate) async fn consume_oauth_authorization_code(&self, id: &str) -> AuthResult<()> {
        self.execute(
            "UPDATE oauth_authorization_codes SET consumed = 1 WHERE id = ?",
            id,
        )
        .await
        .map(drop)
    }

    pub(crate) async fn insert_oauth_access_token(
        &self,
        token: OAuthAccessToken,
    ) -> AuthResult<()> {
        insert(&self.0, token).await
    }

    pub(crate) async fn revoke_oauth_access_token(&self, id: &str) -> AuthResult<()> {
        self.execute(
            "UPDATE oauth_access_tokens SET revoked = 1 WHERE id = ?",
            id,
        )
        .await
        .map(drop)
    }

    /// Revoke the tokens issued for an authorization code, after the code was replayed.
    pub(crate) async fn revoke_oauth_access_tokens_of_code(&self, code_id: &str) -> AuthResult<()> {
        self.execute(
            "UPDATE oauth_access_tokens SET revoked = 1 WHERE code_id = ?",
            code_id,
        )
        .await
        .map(drop)
    }
}
