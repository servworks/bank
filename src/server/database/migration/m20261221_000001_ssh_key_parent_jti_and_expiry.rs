use sea_orm::{DatabaseBackend, Statement};
use sea_orm_migration::prelude::*;

use crate::server::database::entity::{ssh_key, token};

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261221_000001_ssh_key_parent_jti_and_expiry"
    }
}

async fn table_has_column(
    manager: &SchemaManager<'_>,
    table: &str,
    column: &str,
) -> Result<bool, DbErr> {
    if manager.get_database_backend() == DatabaseBackend::Sqlite {
        let rows = manager
            .get_connection()
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("PRAGMA table_info(\"{table}\")"),
            ))
            .await?;
        for row in rows {
            if let Ok(name) = row.try_get::<String>("", "name")
                && name == column
            {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    manager.has_column(table, column).await
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !table_has_column(manager, "ssh_key", "parent_jti").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(ssh_key::Entity)
                        .add_column(ColumnDef::new(ssh_key::Column::ParentJti).string().null())
                        .to_owned(),
                )
                .await?;
        }

        if !table_has_column(manager, "ssh_key", "expires_at").await? {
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
        }

        if !table_has_column(manager, "token", "parent_jti").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(token::Entity)
                        .add_column(ColumnDef::new(token::Column::ParentJti).string().null())
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if table_has_column(manager, "token", "parent_jti").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(token::Entity)
                        .drop_column(token::Column::ParentJti)
                        .to_owned(),
                )
                .await?;
        }

        if table_has_column(manager, "ssh_key", "expires_at").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(ssh_key::Entity)
                        .drop_column(ssh_key::Column::ExpiresAt)
                        .to_owned(),
                )
                .await?;
        }

        if table_has_column(manager, "ssh_key", "parent_jti").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(ssh_key::Entity)
                        .drop_column(ssh_key::Column::ParentJti)
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }
}
