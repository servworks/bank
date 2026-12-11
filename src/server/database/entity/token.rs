//! Token ledger and revocation denylist entity.

use sea_orm::entity::prelude::*;

pub type TokenModel = Model;

/// Recorded or revoked JWT/JWS token entry.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "token")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub jti: String,

    pub name: String,

    #[sea_orm(indexed)]
    pub subject: String,

    pub expires_at: Option<ChronoDateTimeUtc>,

    pub revoked: bool,

    pub created_at: ChronoDateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
