use sea_orm::entity::prelude::*;

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "refresh_responses")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false, column_name = "client_id")]
    pub installation_id: String,
    #[sea_orm(unique)]
    pub token_hash: Vec<u8>,
    pub request_id: String,
    pub response: Vec<u8>,
}
impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refresh_response [redacted]")
    }
}
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::installation::Entity",
        from = "Column::InstallationId",
        to = "super::installation::Column::Id",
        on_delete = "Restrict"
    )]
    Installation,
}
impl ActiveModelBehavior for ActiveModel {}
