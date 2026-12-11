//! Resumable multipart upload sessions shared by generic blobs and OCI uploads.

use sea_orm::entity::prelude::*;

pub type UploadSessionModel = Model;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "upload_session")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub cache_id: i64,
    pub created_by: String,
    #[sea_orm(column_type = "String(StringLen::N(10))")]
    pub compression: String,
    pub expected_sha256: Option<String>,
    pub expected_size: Option<i64>,
    pub bytes_received: i64,
    pub chunks_json: String,
    pub expires_at: ChronoDateTimeUtc,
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

impl ActiveModelBehavior for ActiveModel {}
