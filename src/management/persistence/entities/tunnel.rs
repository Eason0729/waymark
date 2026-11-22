use sea_orm::entity::prelude::*;

/// Cloudflare tunnel identity shared by permitted installations; connector credentials stay on installation records.
/// A tunnel no installation or route uses is pending deletion at Cloudflare.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "tunnels")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
