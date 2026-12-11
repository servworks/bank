//! Mutable symbolic pointers (e.g. `latest`, `stable`) to release tags or artifact paths.

use sea_orm::entity::prelude::*;

pub type ArtifactRefModel = Model;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "artifact_ref")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub cache_id: i64,
    pub name: String,
    pub target: String,
    pub updated_by: Option<String>,
    pub updated_at: ChronoDateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::cache::Entity",
        from = "Column::CacheId",
        to = "super::cache::Column::Id"
    )]
    Cache,
}

impl ActiveModelBehavior for ActiveModel {}
