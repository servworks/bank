//! Named files, CI outputs, and Git release assets inside a cache namespace.

use sea_orm::entity::prelude::*;

pub type ArtifactModel = Model;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "artifact")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub cache_id: i64,
    #[sea_orm(column_type = "String(StringLen::N(24))")]
    pub kind: String,
    pub path: String,
    pub blob_id: i64,
    pub content_type: String,
    pub repo: Option<String>,
    pub git_ref: Option<String>,
    pub platform: Option<String>,
    pub metadata_json: String,
    pub signature: Option<String>,
    pub immutable: bool,
    pub expires_at: Option<ChronoDateTimeUtc>,
    pub created_by: Option<String>,
    pub created_at: ChronoDateTimeUtc,
    pub last_accessed_at: Option<ChronoDateTimeUtc>,
    pub download_count: i64,
    pub yanked: bool,
    pub yank_reason: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::cache::Entity",
        from = "Column::CacheId",
        to = "super::cache::Column::Id"
    )]
    Cache,
    #[sea_orm(
        belongs_to = "super::blob::Entity",
        from = "Column::BlobId",
        to = "super::blob::Column::Id"
    )]
    Blob,
}

impl Related<super::cache::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Cache.def()
    }
}

impl Related<super::blob::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Blob.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
