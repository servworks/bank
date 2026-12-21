use sea_orm_migration::prelude::*;

use crate::server::database::entity::{ssh_key, token};

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261221_000001_ssh_key_parent_jti_and_expiry"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(ssh_key::Entity)
                    .add_column(ColumnDef::new(ssh_key::Column::ParentJti).string().null())
                    .to_owned(),
            )
            .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(ssh_key::Entity)
                    .add_column(
                        ColumnDef::new(ssh_key::Column::ExpiresAt)
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(token::Entity)
                    .add_column(ColumnDef::new(token::Column::ParentJti).string().null())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(token::Entity)
                    .drop_column(token::Column::ParentJti)
                    .to_owned(),
            )
            .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(ssh_key::Entity)
                    .drop_column(ssh_key::Column::ExpiresAt)
                    .to_owned(),
            )
            .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(ssh_key::Entity)
                    .drop_column(ssh_key::Column::ParentJti)
                    .to_owned(),
            )
            .await
    }
}
