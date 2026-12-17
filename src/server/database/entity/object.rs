//! An object in a local cache.
//!
//! It's backed by a NAR in the global cache.

use std::path::PathBuf;
use std::str::FromStr;

use sea_orm::Insert;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::OnConflict;

use super::Json;
use super::chunk::ChunkModel;
use super::nar::NarModel;
use crate::server::core::hash::Hash;
use crate::server::error::{ServerError, ServerResult};
use crate::server::narinfo::{Compression, NarInfo};

pub type ObjectModel = Model;

pub trait InsertExt {
    fn on_conflict_do_update(self) -> Self;
}

/// An object in a binary cache.
#[derive(Debug, Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "object")]
pub struct Model {
    /// Unique numeric ID of the object.
    #[sea_orm(primary_key)]
    pub id: i64,

    /// ID of the binary cache the object belongs to.
    #[sea_orm(indexed)]
    pub cache_id: i64,

    /// ID of the NAR this object points to.
    pub nar_id: i64,

    /// The hash portion of the store path.
    #[sea_orm(column_type = "String(StringLen::N(32))", indexed)]
    pub store_path_hash: String,

    /// The full store path being cached, including the store directory.
    pub store_path: String,

    /// Other store paths this object directly refereces.
    pub references: Json<Vec<String>>,

    /// The system this derivation is built for.
    pub system: Option<String>,

    /// The derivation that produced this object.
    pub deriver: Option<String>,

    /// Client-supplied signatures of this object.
    pub sigs: Json<Vec<String>>,

    /// The content address of this object.
    ///
    /// Technically this might belong to the NAR table since it's
    /// an inherent property of the content, but there are multiple
    /// formats for the CA and the feature isn't stable. So now we
    /// simply treat it as a untrusted string.
    pub ca: Option<String>,

    /// Timestamp when the object is created.
    pub created_at: ChronoDateTimeUtc,

    /// Timestamp when the object is last accessed.
    pub last_accessed_at: Option<ChronoDateTimeUtc>,

    /// The uploader of the object.
    ///
    /// This is a "username." Currently, it's set to the `sub` claim in
    /// the client's JWT.
    pub created_by: Option<String>,

    /// Total download count for this cached object.
    pub download_count: i64,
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
        belongs_to = "super::nar::Entity",
        from = "Column::NarId",
        to = "super::nar::Column::Id"
    )]
    Nar,
}

impl InsertExt for Insert<ActiveModel> {
    fn on_conflict_do_update(self) -> Self {
        self.on_conflict(
            OnConflict::columns([Column::CacheId, Column::StorePathHash])
                .update_columns([
                    Column::NarId,
                    Column::StorePath,
                    Column::References,
                    Column::System,
                    Column::Deriver,
                    Column::Sigs,
                    Column::Ca,
                    Column::CreatedAt,
                    Column::LastAccessedAt,
                    Column::CreatedBy,
                ])
                .to_owned(),
        )
    }
}

impl Model {
    /// Converts this object to a NarInfo.
    pub fn to_nar_info(&self, nar: &NarModel) -> ServerResult<NarInfo> {
        self.to_nar_info_with_chunks(nar, &[])
    }

    /// Converts this object to a NarInfo, populating FileSize and FileHash from chunk metadata.
    pub fn to_nar_info_with_chunks(
        &self,
        nar: &NarModel,
        chunks: &[Option<ChunkModel>],
    ) -> ServerResult<NarInfo> {
        let nar_size: usize = nar
            .nar_size
            .try_into()
            .map_err(ServerError::database_error)?;
        let compression = Compression::from_str(&nar.compression)?;
        let nar_hash = Hash::from_typed(&nar.nar_hash)?;

        let (file_hash, file_size) = if !chunks.is_empty() && chunks.iter().all(Option::is_some) {
            let mut total_file_size: usize = 0;
            let mut all_have_size = true;
            for chunk in chunks.iter().flatten() {
                if let Some(sz) = chunk.file_size
                    && let Ok(u) = usize::try_from(sz)
                {
                    total_file_size = total_file_size.saturating_add(u);
                } else {
                    all_have_size = false;
                }
            }
            let fh = if chunks.len() == 1 {
                chunks[0]
                    .as_ref()
                    .and_then(|c| c.file_hash.as_deref())
                    .and_then(|s| Hash::from_typed(s).ok())
            } else if compression == Compression::None {
                Some(nar_hash.clone())
            } else {
                None
            };
            let fs = if all_have_size {
                Some(total_file_size)
            } else if compression == Compression::None {
                Some(nar_size)
            } else {
                None
            };
            (fh, fs)
        } else if compression == Compression::None {
            (Some(nar_hash.clone()), Some(nar_size))
        } else {
            (None, None)
        };

        Ok(NarInfo {
            store_path: PathBuf::from(self.store_path.to_owned()),
            url: format!("nar/{}.nar", self.store_path_hash.as_str()),

            compression,
            file_hash,
            file_size,
            nar_hash,
            nar_size,
            system: self.system.to_owned(),
            references: self.references.0.to_owned(),
            deriver: self.deriver.to_owned(),
            signature: None,
            ca: self.ca.to_owned(),
        })
    }
}

impl Related<super::cache::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Cache.def()
    }
}

impl Related<super::nar::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Nar.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
