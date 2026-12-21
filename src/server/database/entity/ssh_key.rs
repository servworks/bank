//! Registered user SSH public key entity.

use sea_orm::entity::prelude::*;

pub type SshKeyModel = Model;

/// User-scoped SSH public key authorized for `--ssh` login.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "ssh_key")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,

    #[sea_orm(indexed)]
    pub subject: String,

    pub name: String,

    pub public_key: String,

    #[sea_orm(unique, indexed)]
    pub fingerprint: String,

    pub permissions_json: String,

    pub admin: bool,

    pub parent_jti: Option<String>,

    pub expires_at: Option<ChronoDateTimeUtc>,

    pub created_at: ChronoDateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
