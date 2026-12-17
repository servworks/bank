//! Configured upstream Nix binary caches for pull-through caching and pre-warming.

use sea_orm::entity::prelude::*;

pub type CacheUpstreamModel = Model;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "cache_upstream")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub cache_id: i64,
    pub url: String,
    pub public_keys_json: String,
    pub priority: i32,
    pub enabled: bool,
    pub pull_through: bool,
    pub mirror_mode: String,
    pub hits: i64,
    pub misses: i64,
    pub errors: i64,
    pub last_sync_at: Option<ChronoDateTimeUtc>,
    pub last_error: Option<String>,
    pub created_at: ChronoDateTimeUtc,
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

impl Related<super::cache::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Cache.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
