//! Git LFS object records referencing shared uncompressed blobs.

use sea_orm::entity::prelude::*;

pub type LfsObjectModel = Model;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "lfs_object")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub cache_id: i64,
    pub repo: String,
    pub oid: String,
    pub blob_id: i64,
    pub size: i64,
    pub created_by: Option<String>,
    pub created_at: ChronoDateTimeUtc,
    pub download_count: i64,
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

impl ActiveModelBehavior for ActiveModel {}
