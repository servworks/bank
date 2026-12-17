use sea_orm_migration::prelude::*;

use crate::server::database::entity::{cache, cache_upstream};

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261217_000002_cache_upstream"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(cache_upstream::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(cache_upstream::Column::Id)
                            .big_integer()
                            .not_null()
                            .auto_increment()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::CacheId)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::Url)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::PublicKeysJson)
                            .text()
                            .not_null()
                            .default("[]"),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::Priority)
                            .integer()
                            .not_null()
                            .default(40),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::Enabled)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::PullThrough)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::MirrorMode)
                            .string_len(32)
                            .not_null()
                            .default("pull_through"),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::Hits)
                            .big_integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::Misses)
                            .big_integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::Errors)
                            .big_integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::LastSyncAt)
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::LastError)
                            .text()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(cache_upstream::Column::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk-cache-upstream-cache-id")
                            .from(cache_upstream::Entity, cache_upstream::Column::CacheId)
                            .to(cache::Entity, cache::Column::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-cache-upstream-cache-priority")
                    .if_not_exists()
                    .table(cache_upstream::Entity)
                    .col(cache_upstream::Column::CacheId)
                    .col(cache_upstream::Column::Priority)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(cache_upstream::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}
