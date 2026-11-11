use sea_orm::entity::prelude::*;

/// Approved installation, access-token hash and installation-specific tunnel access.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "clients")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub display_name: String,
    pub approved_seconds: Option<i64>,
    pub approved_nanos: Option<i32>,
    pub revoked: bool,
    #[sea_orm(unique, column_name = "credential_hash")]
    pub access_token_hash: Option<Vec<u8>>,
    #[sea_orm(unique)]
    pub refresh_token_hash: Option<Vec<u8>>,
    pub tunnel_id: Option<String>,
    pub connector_token: Option<String>,
    pub tunnel_expires_seconds: Option<i64>,
    pub tunnel_expires_nanos: Option<i32>,
}

/// SeaORM relationship definitions used for foreign keys and related-record queries.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::tunnel::Entity",
        from = "Column::TunnelId",
        to = "super::tunnel::Column::Id",
        on_update = "Cascade",
        on_delete = "Restrict"
    )]
    Tunnel,
}

impl Related<super::tunnel::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Tunnel.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
