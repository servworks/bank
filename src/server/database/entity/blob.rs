//! Content-addressed immutable byte stream shared across artifacts, Git LFS, and OCI.

use sea_orm::entity::prelude::*;

pub type BlobModel = Model;

#[derive(EnumIter, DeriveActiveEnum, Debug, Clone, PartialEq, Eq)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(1))")]
pub enum BlobState {
    #[sea_orm(string_value = "V")]
    Valid,
    #[sea_orm(string_value = "P")]
    PendingUpload,
    #[sea_orm(string_value = "D")]
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "blob")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub state: BlobState,
    pub sha256: String,
    pub blake3: String,
    pub size: i64,
    #[sea_orm(column_type = "String(StringLen::N(10))")]
    pub compression: String,
    pub num_chunks: i32,
    pub holders_count: i32,
    pub created_at: ChronoDateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::blob_chunkref::Entity")]
    BlobChunkRef,
}

impl ActiveModelBehavior for ActiveModel {}
