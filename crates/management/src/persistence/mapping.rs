//! Explicit mapping between persisted records and application read models.
//! Reported instance state and removal eligibility are derived by the application.

use sea_orm::{DbErr, Set};
use waymark_protocol::interconnect as api;

use super::entities::*;

fn invalid(field: &str) -> DbErr {
    DbErr::Type(format!("invalid persisted {field}"))
}

pub(super) fn revision(value: u64) -> Result<i64, DbErr> {
    value.try_into().map_err(|_| invalid("revision"))
}

pub(super) fn unsigned(value: i64) -> Result<u64, DbErr> {
    value.try_into().map_err(|_| invalid("revision"))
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

pub(super) fn client(model: client::Model) -> Result<super::Installation, DbErr> {
    Ok(super::Installation {
        client_id: model.id,
        display_name: model.display_name,
        approved_at: timestamp(model.approved_seconds, model.approved_nanos)?,
        revoked: model.revoked,
    })
}

pub(super) fn client_active(
    client: &super::Installation,
    hash: Option<Vec<u8>>,
    tunnel: Option<api::Tunnel>,
) -> client::ActiveModel {
    client::ActiveModel {
        id: Set(client.client_id.clone()),
        display_name: Set(client.display_name.clone()),
        approved_seconds: Set(client
            .approved_at
            .map(|t| prost_types::Timestamp::from(t).seconds)),
        approved_nanos: Set(client
            .approved_at
            .map(|t| prost_types::Timestamp::from(t).nanos)),
        revoked: Set(client.revoked),
        access_token_hash: Set(hash),
        refresh_token_hash: Set(None),
        tunnel_id: Set(tunnel.as_ref().map(|t| t.id.clone())),
        connector_token: Set(tunnel.as_ref().map(|t| t.token.clone())),
        tunnel_expires_seconds: Set(None),
        tunnel_expires_nanos: Set(None),
    }
}

// Each installation receives credentials for its assigned tunnel.
pub(super) fn tunnel_access(model: client::Model) -> Result<Option<api::Tunnel>, DbErr> {
    let expiry = timestamp(model.tunnel_expires_seconds, model.tunnel_expires_nanos)?;
    match (model.tunnel_id, model.connector_token) {
        (Some(tunnel_id), Some(connector_token)) => Ok(Some(api::Tunnel {
            id: tunnel_id,
            token: connector_token,
        })),
        (None, None) if expiry.is_none() => Ok(None),
        _ => Err(invalid("tunnel access")),
    }
}

pub(super) fn tunnel_active(value: &api::Tunnel) -> tunnel::ActiveModel {
    tunnel::ActiveModel {
        id: Set(value.id.clone()),
    }
}

pub(super) fn registration(
    model: registration::Model,
    mut paths: Vec<registration_path::Model>,
) -> Result<super::Registration, DbErr> {
    paths.sort_by_key(|p| p.position);
    Ok(super::Registration {
        route: api::Route {
            id: model.id,
            hostname: model.hostname,
            client_id: model.client_id,
            paths: paths.into_iter().map(|p| p.path).collect(),
        },
        tunnel_id: model.tunnel_id,
    })
}
