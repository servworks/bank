//! Garbage collection run audit history.

use sea_orm::entity::prelude::*;

pub type GcRunModel = Model;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "gc_run")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub started_at: ChronoDateTimeUtc,
    pub finished_at: Option<ChronoDateTimeUtc>,
    pub dry_run: bool,
    pub cache_name: Option<String>,
    pub objects_deleted: i64,
    pub blobs_deleted: i64,
    pub chunks_deleted: i64,
    pub bytes_reclaimed: i64,
    #[sea_orm(column_type = "String(StringLen::N(32))")]
    pub status: String,
    pub error: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
