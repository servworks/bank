use std::collections::HashSet;

use sea_orm_migration::prelude::*;

use crate::server::database::entity::{blob, cache, cache_blob, oci_manifest, oci_manifest_blob};

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261210_000004_create_cache_blob_and_manifest_blob"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(cache_blob::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(cache_blob::Column::CacheId)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(cache_blob::Column::BlobId)
                            .big_integer()
                            .not_null(),
                    )
                    .primary_key(
                        Index::create()
                            .col(cache_blob::Column::CacheId)
                            .col(cache_blob::Column::BlobId),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_cache_blob_cache")
                            .from(cache_blob::Entity, cache_blob::Column::CacheId)
                            .to(cache::Entity, cache::Column::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_cache_blob_blob")
                            .from(cache_blob::Entity, cache_blob::Column::BlobId)
                            .to(blob::Entity, blob::Column::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-cache-blob-blob")
                    .if_not_exists()
                    .table(cache_blob::Entity)
                    .col(cache_blob::Column::BlobId)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(oci_manifest_blob::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(oci_manifest_blob::Column::ManifestId)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(oci_manifest_blob::Column::BlobId)
                            .big_integer()
                            .not_null(),
                    )
                    .primary_key(
                        Index::create()
                            .col(oci_manifest_blob::Column::ManifestId)
                            .col(oci_manifest_blob::Column::BlobId),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_oci_manifest_blob_manifest")
                            .from(
                                oci_manifest_blob::Entity,
                                oci_manifest_blob::Column::ManifestId,
                            )
                            .to(oci_manifest::Entity, oci_manifest::Column::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_oci_manifest_blob_blob")
                            .from(oci_manifest_blob::Entity, oci_manifest_blob::Column::BlobId)
                            .to(blob::Entity, blob::Column::Id)
                            .on_delete(ForeignKeyAction::Restrict),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-oci-manifest-blob-blob")
                    .if_not_exists()
                    .table(oci_manifest_blob::Entity)
                    .col(oci_manifest_blob::Column::BlobId)
                    .to_owned(),
            )
            .await?;

        // Backfill cache_blob from existing cache-scoped tables.
        let db = manager.get_connection();
        for table in ["artifact", "lfs_object", "oci_manifest"] {
            let sql = format!(
                "INSERT INTO cache_blob (cache_id, blob_id) \
                 SELECT DISTINCT t.cache_id, t.blob_id FROM {table} t \
                 WHERE NOT EXISTS ( \
                     SELECT 1 FROM cache_blob cb \
                     WHERE cb.cache_id = t.cache_id AND cb.blob_id = t.blob_id \
                 )"
            );
            db.execute_unprepared(&sql).await?;
        }

        // Backfill oci_manifest_blob and cache_blob from oci_manifest.referenced_blob_ids_json.
        let backend = db.get_database_backend();
        let blob_stmt = backend.build(
            &Query::select()
                .from(blob::Entity)
                .column(blob::Column::Id)
                .to_owned(),
        );
        let existing_blobs: HashSet<i64> = db
            .query_all_raw(blob_stmt)
            .await?
            .into_iter()
            .filter_map(|row| row.try_get::<i64>("", "id").ok())
            .collect();

        let manifest_stmt = backend.build(
            &Query::select()
                .from(oci_manifest::Entity)
                .columns([
                    oci_manifest::Column::Id,
                    oci_manifest::Column::CacheId,
                    oci_manifest::Column::ReferencedBlobIdsJson,
                ])
                .to_owned(),
        );
        for row in db.query_all_raw(manifest_stmt).await? {
            let manifest_id: i64 = row.try_get("", "id")?;
            let cache_id: i64 = row.try_get("", "cache_id")?;
            let ref_json: String = row.try_get("", "referenced_blob_ids_json")?;
            let Ok(blob_ids) = serde_json::from_str::<Vec<i64>>(&ref_json) else {
                continue;
            };
            for blob_id in blob_ids {
                if !existing_blobs.contains(&blob_id) {
                    continue;
                }
                let ins_mb = Query::insert()
                    .into_table(oci_manifest_blob::Entity)
                    .columns([
                        oci_manifest_blob::Column::ManifestId,
                        oci_manifest_blob::Column::BlobId,
                    ])
                    .values_panic([manifest_id.into(), blob_id.into()])
                    .on_conflict(
                        OnConflict::columns([
                            oci_manifest_blob::Column::ManifestId,
                            oci_manifest_blob::Column::BlobId,
                        ])
                        .do_nothing()
                        .to_owned(),
                    )
                    .to_owned();
                db.execute_raw(backend.build(&ins_mb)).await?;

                let ins_cb = Query::insert()
                    .into_table(cache_blob::Entity)
                    .columns([cache_blob::Column::CacheId, cache_blob::Column::BlobId])
                    .values_panic([cache_id.into(), blob_id.into()])
                    .on_conflict(
                        OnConflict::columns([
                            cache_blob::Column::CacheId,
                            cache_blob::Column::BlobId,
                        ])
                        .do_nothing()
                        .to_owned(),
                    )
                    .to_owned();
                db.execute_raw(backend.build(&ins_cb)).await?;
            }
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in ["oci_manifest_blob", "cache_blob"] {
            manager
                .drop_table(
                    Table::drop()
                        .table(Alias::new(table))
                        .if_exists()
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
