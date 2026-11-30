//! Explicit mapping between persisted records and application read models.
//! Reported instance state and removal eligibility are derived by the application.

use sea_orm::{DbErr, Set};

use super::entities::*;
use crate::management::domain::{
    account::{EnrollmentState, TotpEnrollment},
    installation::Installation,
    route::Route,
    session::BrowserSession,
};

fn invalid(field: &str) -> DbErr {
    DbErr::Type(format!("invalid persisted {field}"))
}

fn timestamp(
    seconds: Option<i64>,
    nanos: Option<i32>,
) -> Result<Option<std::time::SystemTime>, DbErr> {
    match (seconds, nanos) {
        (None, None) => Ok(None),
        (Some(seconds), Some(nanos)) if (0..1_000_000_000).contains(&nanos) => {
            prost_types::Timestamp { seconds, nanos }
                .try_into()
                .map(Some)
                .map_err(|_| invalid("timestamp"))
        }
        _ => Err(invalid("timestamp")),
    }
}

pub(super) fn installation(model: installation::Model) -> Result<Installation, DbErr> {
    Ok(Installation {
        id: model.id,
        display_name: model.display_name,
        approved_at: timestamp(model.approved_seconds, model.approved_nanos)?,
        revoked: model.revoked,
    })
}

pub(super) fn installation_active(
    installation: &Installation,
    hash: Option<Vec<u8>>,
    tunnel: Option<super::AssignedTunnel>,
) -> installation::ActiveModel {
    installation::ActiveModel {
        id: Set(installation.id.clone()),
        display_name: Set(installation.display_name.clone()),
        approved_seconds: Set(installation
            .approved_at
            .map(|t| prost_types::Timestamp::from(t).seconds)),
        approved_nanos: Set(installation
            .approved_at
            .map(|t| prost_types::Timestamp::from(t).nanos)),
        revoked: Set(installation.revoked),
        access_token_hash: Set(hash),
        refresh_token_hash: Set(None),
        tunnel_id: Set(tunnel.as_ref().map(|t| t.id.clone())),
        connector_token: Set(tunnel.as_ref().map(|t| t.token.clone())),
        tunnel_expires_seconds: Set(None),
        tunnel_expires_nanos: Set(None),
    }
}

// Each installation receives credentials for its assigned tunnel.
pub(super) fn tunnel_access(
    model: installation::Model,
) -> Result<Option<super::AssignedTunnel>, DbErr> {
    let expiry = timestamp(model.tunnel_expires_seconds, model.tunnel_expires_nanos)?;
    match (model.tunnel_id, model.connector_token) {
        (Some(tunnel_id), Some(connector_token)) => Ok(Some(super::AssignedTunnel {
            id: tunnel_id,
            token: connector_token,
        })),
        (None, None) if expiry.is_none() => Ok(None),
        _ => Err(invalid("tunnel access")),
    }
}

pub(super) fn tunnel_active(value: &super::AssignedTunnel) -> tunnel::ActiveModel {
    tunnel::ActiveModel {
        id: Set(value.id.clone()),
    }
}

pub(super) fn route(model: route::Model) -> Route {
    Route {
        id: model.id,
        hostname: model.hostname,
        installation_id: model.installation_id,
        tunnel_id: model.tunnel_id,
    }
}

pub(super) fn route_active(route: &Route) -> route::ActiveModel {
    route::ActiveModel {
        id: Set(route.id.clone()),
        hostname: Set(route.hostname.clone()),
        installation_id: Set(route.installation_id.clone()),
        tunnel_id: Set(route.tunnel_id.clone()),
    }
}

pub(super) fn browser_session(model: browser_session::Model) -> BrowserSession {
    BrowserSession {
        id: model.id,
        user_id: model.user_id,
        token_hash: model.token_hash,
        dashboard_token_hash: model.dashboard_token_hash,
        created_at: model.created_at,
        expires_at: model.expires_at,
        revoked: model.revoked,
    }
}

pub(super) fn browser_session_model(session: BrowserSession) -> browser_session::Model {
    browser_session::Model {
        id: session.id,
        user_id: session.user_id,
        token_hash: session.token_hash,
        dashboard_token_hash: session.dashboard_token_hash,
        created_at: session.created_at,
        expires_at: session.expires_at,
        revoked: session.revoked,
    }
}

/// TOTP enrollment states as stored.
pub(super) fn enrollment_state(state: EnrollmentState) -> &'static str {
    match state {
        EnrollmentState::Pending => "pending",
        EnrollmentState::Confirmed => "confirmed",
        EnrollmentState::Cancelled => "cancelled",
    }
}

pub(super) fn totp_enrollment(model: totp_enrollment::Model) -> Result<TotpEnrollment, DbErr> {
    let state = [
        EnrollmentState::Pending,
        EnrollmentState::Confirmed,
        EnrollmentState::Cancelled,
    ]
    .into_iter()
    .find(|state| enrollment_state(*state) == model.state)
    .ok_or_else(|| invalid("TOTP enrollment state"))?;
    Ok(TotpEnrollment {
        id: model.id,
        user_id: model.user_id,
        secret: model.secret,
        digits: model.digits,
        credential_generation: model.credential_generation,
        expires_at: model.expires_at,
        state,
    })
}

pub(super) fn totp_enrollment_model(enrollment: TotpEnrollment) -> totp_enrollment::Model {
    totp_enrollment::Model {
        id: enrollment.id,
        user_id: enrollment.user_id,
        secret: enrollment.secret,
        digits: enrollment.digits,
        credential_generation: enrollment.credential_generation,
        expires_at: enrollment.expires_at,
        state: enrollment_state(enrollment.state).to_owned(),
    }
}
