use sea_orm_migration::prelude::*;

use crate::server::database::entity::ssh_key::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261210_000002_create_ssh_key_table"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Entity)
                    .if_not_exists()
                    .col(ColumnDef::new(Column::Id).string().not_null().primary_key())
                    .col(ColumnDef::new(Column::Subject).string().not_null())
                    .col(ColumnDef::new(Column::Name).string().not_null())
                    .col(ColumnDef::new(Column::PublicKey).string().not_null())
                    .col(
                        ColumnDef::new(Column::Fingerprint)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(Column::PermissionsJson).string().not_null())
                    .col(
                        ColumnDef::new(Column::Admin)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .col(
                        ColumnDef::new(Column::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-ssh-key-subject")
                    .if_not_exists()
                    .table(Entity)
                    .col(Column::Subject)
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-ssh-key-fingerprint")
                    .if_not_exists()
                    .table(Entity)
                    .col(Column::Fingerprint)
                    .to_owned(),
            )
            .await
    }
}
