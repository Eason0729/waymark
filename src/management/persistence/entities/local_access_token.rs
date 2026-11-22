use sea_orm::entity::prelude::*;

/// Stored local installation access token reused by Core bootstrap across restart.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "local_credentials")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub singleton: i32,
    #[sea_orm(unique, column_name = "client_id")]
    pub installation_id: String,
    #[sea_orm(column_name = "credential")]
    pub access_token: String,
}

/// SeaORM relationship definitions used for foreign keys and related-record queries.
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::installation::Entity",
        from = "Column::InstallationId",
        to = "super::installation::Column::Id",
        on_update = "Cascade",
        on_delete = "Restrict"
    )]
    Installation,
}

impl Related<super::installation::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Installation.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
