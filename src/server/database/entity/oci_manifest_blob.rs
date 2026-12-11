//! Normalized join table linking OCI manifests to their referenced config/layer blobs.

use sea_orm::entity::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "oci_manifest_blob")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub manifest_id: i64,
    #[sea_orm(primary_key, auto_increment = false)]
    pub blob_id: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::oci_manifest::Entity",
        from = "Column::ManifestId",
        to = "super::oci_manifest::Column::Id",
        on_delete = "Cascade"
    )]
    OciManifest,
    #[sea_orm(
        belongs_to = "super::blob::Entity",
        from = "Column::BlobId",
        to = "super::blob::Column::Id",
        on_delete = "Restrict"
    )]
    Blob,
}

impl ActiveModelBehavior for ActiveModel {}
