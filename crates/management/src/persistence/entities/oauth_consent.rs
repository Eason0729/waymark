use sea_orm::entity::prelude::*;

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "oauth_consents")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub service_address: String,
    pub scope: String,
    pub code_challenge: String,
    pub token_endpoint_auth_method: String,
    pub state: Option<String>,
    pub user_id: Option<String>,
    pub binding_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub approved: Option<bool>,
    pub approval_id: Option<String>,
    pub code_id: Option<String>,
    pub response: Option<Vec<u8>>,
}
impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("oauth_consent [redacted]")
    }
}
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::user::Entity",
        from = "Column::UserId",
        to = "super::user::Column::Id",
        on_delete = "Cascade"
    )]
    Owner,
}
impl ActiveModelBehavior for ActiveModel {}
