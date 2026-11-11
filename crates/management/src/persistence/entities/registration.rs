use sea_orm::entity::prelude::*;
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "domains")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    #[sea_orm(unique)]
    pub hostname: String,
    pub client_id: String,
    pub tunnel_id: String,
}
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::registration_path::Entity")]
    RegistrationPath,
}
impl Related<super::registration_path::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::RegistrationPath.def()
    }
}
impl ActiveModelBehavior for ActiveModel {}
