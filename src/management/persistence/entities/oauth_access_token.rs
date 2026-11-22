use sea_orm::entity::prelude::*;

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "oauth_access_tokens")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub approval_id: String,
    pub code_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}
impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("oauth_access_token [redacted]")
    }
}
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::oauth_approval::Entity",
        from = "Column::ApprovalId",
        to = "super::oauth_approval::Column::Id",
        on_delete = "Cascade"
    )]
    Approval,
}
impl ActiveModelBehavior for ActiveModel {}
