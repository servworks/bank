//! Join table authorizing specific content-addressed blobs within a cache tenant.

use sea_orm::entity::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "cache_blob")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub cache_id: i64,
    #[sea_orm(primary_key, auto_increment = false)]
    pub blob_id: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::cache::Entity",
        from = "Column::CacheId",
        to = "super::cache::Column::Id",
        on_delete = "Cascade"
    )]
    Cache,
    #[sea_orm(
        belongs_to = "super::blob::Entity",
        from = "Column::BlobId",
        to = "super::blob::Column::Id",
        on_delete = "Cascade"
    )]
    Blob,
}

impl ActiveModelBehavior for ActiveModel {}
