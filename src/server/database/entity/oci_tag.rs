//! Mutable OCI tags pointing to OCI manifests.

use sea_orm::entity::prelude::*;

pub type OciTagModel = Model;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "oci_tag")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub cache_id: i64,
    pub repository: String,
    pub tag: String,
    pub manifest_id: i64,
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
    #[sea_orm(
        belongs_to = "super::oci_manifest::Entity",
        from = "Column::ManifestId",
        to = "super::oci_manifest::Column::Id"
    )]
    OciManifest,
}

impl ActiveModelBehavior for ActiveModel {}
