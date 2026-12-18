//! Artifact metadata editing, release repository/version browsing, and normalized pin listing endpoints.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use axum::{
    Json, Router,
    extract::{Extension, Path, Query},
    routing::{get, patch},
};
use chrono::{DateTime, Utc};
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, LikeExpr};
use sea_orm::{ConnectionTrait, ExprTrait as _, QueryOrder, Statement};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::server::api::artifacts::{
    ReleaseRefDetail, escape_like_prefix, patch_artifact_meta, validate_repo_segments,
};
use crate::server::core::cache::CacheName;
use crate::server::database::entity::artifact::{self, Entity as Artifact};
use crate::server::database::entity::artifact_ref::{self, Entity as ArtifactRef};
use crate::server::database::entity::blob::Entity as Blob;
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route(
            "/api/v1/caches/{cache}/artifacts/{*path}",
            patch(patch_artifact_meta),
        )
        .route("/api/v1/caches/{cache}/releases", get(list_release_repos))
        .route(
            "/api/v1/caches/{cache}/releases/{*rest}",
            get(dispatch_release_v1),
        )
        .route("/api/v1/caches/{cache}/pins", get(list_pins_v1))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreIdent {
    Num(u64),
    Alpha(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Num(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreIdent>,
}

impl Ord for ParsedSemver {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for ParsedSemver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver(tag: &str) -> Option<ParsedSemver> {
    let trimmed = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag);
    let without_build = trimmed.split('+').next()?;
    let (core, pre_str) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        Some(_) => return None,
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(ps) = pre_str {
        for ident in ps.split('.') {
            if ident.is_empty() {
                return None;
            }
            if let Ok(n) = ident.parse::<u64>() {
                pre.push(PreIdent::Num(n));
            } else {
                pre.push(PreIdent::Alpha(ident.to_owned()));
            }
        }
    }
    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

pub(crate) fn compare_version_tags_desc(
    a_tag: &str,
    a_created: DateTime<Utc>,
    b_tag: &str,
    b_created: DateTime<Utc>,
) -> Ordering {
    match (parse_semver(a_tag), parse_semver(b_tag)) {
        (Some(sa), Some(sb)) => sb
            .cmp(&sa)
            .then_with(|| b_created.cmp(&a_created))
            .then_with(|| b_tag.cmp(a_tag)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => b_created.cmp(&a_created).then_with(|| b_tag.cmp(a_tag)),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ListReleasesQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    offset: Option<u64>,
}

fn escape_like_contains(needle: &str) -> String {
    let mut out = String::with_capacity(needle.len() + 2);
    out.push('%');
    for ch in needle.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out.push('%');
    out
}

async fn list_release_repos(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<ListReleasesQuery>,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let backend = db.get_database_backend();
    let now = Utc::now();
    let limit = std::cmp::Ord::min(query.limit.unwrap_or(50), 500);
    let offset = query.offset.unwrap_or(0);
    let q_filter = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_like_contains);

    let total: i64 = if let Some(ref pat) = q_filter {
        db.query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(DISTINCT repo) AS cnt FROM artifact \
             WHERE cache_id = $1 AND kind = 'release' AND repo IS NOT NULL \
             AND (expires_at IS NULL OR expires_at > $2) \
             AND repo LIKE $3 ESCAPE '\\'",
            [cache.id.into(), now.into(), pat.clone().into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0)
    } else {
        db.query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(DISTINCT repo) AS cnt FROM artifact \
             WHERE cache_id = $1 AND kind = 'release' AND repo IS NOT NULL \
             AND (expires_at IS NULL OR expires_at > $2)",
            [cache.id.into(), now.into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0)
    };

    let rows = if let Some(ref pat) = q_filter {
        db.query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT a.repo AS repo, COUNT(a.id) AS asset_count, \
             COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS total_bytes, \
             COALESCE(CAST(SUM(a.download_count) AS BIGINT), 0) AS total_downloads, \
             MAX(a.created_at) AS last_published_at \
             FROM artifact a INNER JOIN blob b ON b.id = a.blob_id \
             WHERE a.cache_id = $1 AND a.kind = 'release' AND a.repo IS NOT NULL \
             AND (a.expires_at IS NULL OR a.expires_at > $2) \
             AND a.repo LIKE $3 ESCAPE '\\' \
             GROUP BY a.repo ORDER BY last_published_at DESC, a.repo ASC LIMIT $4 OFFSET $5",
            [
                cache.id.into(),
                now.into(),
                pat.clone().into(),
                (limit as i64).into(),
                (offset as i64).into(),
            ],
        ))
        .await
        .map_err(ServerError::database_error)?
    } else {
        db.query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT a.repo AS repo, COUNT(a.id) AS asset_count, \
             COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS total_bytes, \
             COALESCE(CAST(SUM(a.download_count) AS BIGINT), 0) AS total_downloads, \
             MAX(a.created_at) AS last_published_at \
             FROM artifact a INNER JOIN blob b ON b.id = a.blob_id \
             WHERE a.cache_id = $1 AND a.kind = 'release' AND a.repo IS NOT NULL \
             AND (a.expires_at IS NULL OR a.expires_at > $2) \
             GROUP BY a.repo ORDER BY last_published_at DESC, a.repo ASC LIMIT $3 OFFSET $4",
            [
                cache.id.into(),
                now.into(),
                (limit as i64).into(),
                (offset as i64).into(),
            ],
        ))
        .await
        .map_err(ServerError::database_error)?
    };

    let all_refs = ArtifactRef::find()
        .filter(artifact_ref::Column::CacheId.eq(cache.id))
        .filter(
            Expr::col(artifact_ref::Column::Name)
                .like(LikeExpr::new(escape_like_prefix("releases/")).escape('\\')),
        )
        .order_by_asc(artifact_ref::Column::Name)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut refs_by_repo: HashMap<String, Vec<ReleaseRefDetail>> = HashMap::new();
    for r in all_refs {
        if let Some(rest) = r.name.strip_prefix("releases/")
            && let Some((repo_part, channel)) = rest.rsplit_once('/')
            && !repo_part.is_empty()
            && !channel.is_empty()
        {
            refs_by_repo
                .entry(repo_part.to_owned())
                .or_default()
                .push(ReleaseRefDetail {
                    channel: channel.to_owned(),
                    target: r.target,
                    updated_by: r.updated_by,
                    updated_at: r.updated_at.to_rfc3339(),
                });
        }
    }

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let repo: String = row.try_get("", "repo").unwrap_or_default();
        let asset_count: i64 = row.try_get("", "asset_count").unwrap_or(0);
        let total_bytes: i64 = row.try_get("", "total_bytes").unwrap_or(0);
        let total_downloads: i64 = row.try_get("", "total_downloads").unwrap_or(0);
        let last_published_at: Option<DateTime<Utc>> =
            row.try_get::<DateTime<Utc>>("", "last_published_at").ok();

        let tag_rows = db
            .query_all_raw(Statement::from_sql_and_values(
                backend,
                "SELECT git_ref AS tag, MAX(created_at) AS created_at \
                 FROM artifact \
                 WHERE cache_id = $1 AND kind = 'release' AND repo = $2 AND git_ref IS NOT NULL \
                 AND (expires_at IS NULL OR expires_at > $3) \
                 GROUP BY git_ref",
                [cache.id.into(), repo.clone().into(), now.into()],
            ))
            .await
            .map_err(ServerError::database_error)?;
        let mut tags: Vec<(String, DateTime<Utc>)> = tag_rows
            .into_iter()
            .filter_map(|tr| {
                let tag: String = tr.try_get("", "tag").ok()?;
                let ts: DateTime<Utc> = tr.try_get("", "created_at").unwrap_or_else(|_| Utc::now());
                Some((tag, ts))
            })
            .collect();
        tags.sort_by(|(ta, ca), (tb, cb)| compare_version_tags_desc(ta, *ca, tb, *cb));
        let latest_version = tags.first().map(|(t, _)| t.clone());
        let version_count = tags.len();

        let ref_details = refs_by_repo.remove(&repo).unwrap_or_default();
        let refs: BTreeMap<String, String> = ref_details
            .iter()
            .map(|rd| (rd.channel.clone(), rd.target.clone()))
            .collect();

        items.push(json!({
            "repo": repo,
            "latest_version": latest_version,
            "version_count": version_count,
            "refs": refs,
            "ref_details": ref_details,
            "asset_count": asset_count,
            "total_bytes": total_bytes,
            "total_downloads": total_downloads,
            "last_published_at": last_published_at.map(|t| t.to_rfc3339()),
        }));
    }

    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

async fn dispatch_release_v1(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
) -> ServerResult<Json<Value>> {
    let rest = raw_rest.trim_start_matches('/');
    let Some(repo_raw) = rest.strip_suffix("/versions") else {
        return Err(ErrorKind::NotFound.into());
    };
    let repo_parts: Vec<&str> = repo_raw.split('/').collect();
    let repo_slug = validate_repo_segments(&repo_parts)?;
    list_release_versions(state, req_state, cache_name, repo_slug).await
}

#[derive(Debug, Serialize)]
struct VersionEntry {
    version: String,
    channels: Vec<String>,
    ref_details: Vec<ReleaseRefDetail>,
    asset_count: usize,
    total_bytes: i64,
    download_count: i64,
    yanked: bool,
    yanked_count: usize,
    created_at: String,
}

async fn list_release_versions(
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let now = Utc::now();
    let rows = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Kind.eq("release"))
        .filter(artifact::Column::Repo.eq(&repo_slug))
        .filter(
            artifact::Column::ExpiresAt
                .is_null()
                .or(artifact::Column::ExpiresAt.gt(now)),
        )
        .find_also_related(Blob)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let ref_prefix = format!("releases/{repo_slug}/");
    let escaped = escape_like_prefix(&ref_prefix);
    let ref_rows = ArtifactRef::find()
        .filter(artifact_ref::Column::CacheId.eq(cache.id))
        .filter(Expr::col(artifact_ref::Column::Name).like(LikeExpr::new(escaped).escape('\\')))
        .order_by_asc(artifact_ref::Column::Name)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut refs_map: BTreeMap<String, String> = BTreeMap::new();
    let mut all_ref_details: Vec<ReleaseRefDetail> = Vec::new();
    let mut refs_by_target: HashMap<String, Vec<ReleaseRefDetail>> = HashMap::new();
    for r in ref_rows {
        if let Some(ch) = r.name.strip_prefix(&ref_prefix)
            && !ch.contains('/')
        {
            let detail = ReleaseRefDetail {
                channel: ch.to_owned(),
                target: r.target.clone(),
                updated_by: r.updated_by,
                updated_at: r.updated_at.to_rfc3339(),
            };
            refs_map.insert(ch.to_owned(), r.target.clone());
            all_ref_details.push(detail.clone());
            refs_by_target.entry(r.target).or_default().push(detail);
        }
    }

    struct Acc {
        asset_count: usize,
        total_bytes: i64,
        download_count: i64,
        yanked_count: usize,
        latest_created: DateTime<Utc>,
    }

    let mut grouped: HashMap<String, Acc> = HashMap::new();
    for (row, maybe_blob) in rows {
        let Some(tag) = row.git_ref else {
            continue;
        };
        let sz = maybe_blob.map(|b| b.size).unwrap_or(0);
        let entry = grouped.entry(tag).or_insert_with(|| Acc {
            asset_count: 0,
            total_bytes: 0,
            download_count: 0,
            yanked_count: 0,
            latest_created: row.created_at,
        });
        entry.asset_count += 1;
        entry.total_bytes = entry.total_bytes.saturating_add(sz);
        entry.download_count = entry.download_count.saturating_add(row.download_count);
        if row.yanked {
            entry.yanked_count += 1;
        }
        if row.created_at > entry.latest_created {
            entry.latest_created = row.created_at;
        }
    }

    let mut sortable: Vec<(String, DateTime<Utc>, Acc)> = grouped
        .into_iter()
        .map(|(tag, acc)| {
            let ts = acc.latest_created;
            (tag, ts, acc)
        })
        .collect();
    sortable.sort_by(|(ta, ca, _), (tb, cb, _)| compare_version_tags_desc(ta, *ca, tb, *cb));

    let versions: Vec<VersionEntry> = sortable
        .into_iter()
        .map(|(tag, ts, acc)| {
            let details = refs_by_target.remove(&tag).unwrap_or_default();
            let channels = details.iter().map(|d| d.channel.clone()).collect();
            VersionEntry {
                version: tag,
                channels,
                ref_details: details,
                asset_count: acc.asset_count,
                total_bytes: acc.total_bytes,
                download_count: acc.download_count,
                yanked: acc.asset_count > 0 && acc.yanked_count == acc.asset_count,
                yanked_count: acc.yanked_count,
                created_at: ts.to_rfc3339(),
            }
        })
        .collect();

    let total = versions.len();
    Ok(Json(json!({
        "repo": repo_slug,
        "versions": versions,
        "refs": refs_map,
        "ref_details": all_ref_details,
        "total": total,
    })))
}

async fn list_pins_v1(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let backend = db.get_database_backend();
    let rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT p.name AS name, p.store_path AS store_path, \
             p.updated_by AS updated_by, p.updated_at AS updated_at, \
             o.id AS obj_id, n.nar_size AS nar_size, o.created_at AS obj_created_at \
             FROM pin p \
             LEFT JOIN object o ON o.cache_id = p.cache_id AND o.store_path = p.store_path \
             LEFT JOIN nar n ON n.id = o.nar_id \
             WHERE p.cache_id = $1 \
             ORDER BY p.name ASC",
            [cache.id.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;

    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        let name: String = r.try_get("", "name").unwrap_or_default();
        let store_path: String = r.try_get("", "store_path").unwrap_or_default();
        let updated_by: Option<String> = r.try_get("", "updated_by").ok().flatten();
        let updated_at: String = r
            .try_get::<DateTime<Utc>>("", "updated_at")
            .map(|t| t.to_rfc3339())
            .or_else(|_| r.try_get::<String>("", "updated_at"))
            .unwrap_or_default();
        let obj_id: Option<i64> = r.try_get("", "obj_id").ok().flatten();
        let object_exists = obj_id.is_some();
        let nar_size: Option<i64> = r.try_get("", "nar_size").ok().flatten();
        let created_at: Option<String> = r
            .try_get::<Option<DateTime<Utc>>>("", "obj_created_at")
            .ok()
            .flatten()
            .map(|t| t.to_rfc3339())
            .or_else(|| {
                r.try_get::<Option<String>>("", "obj_created_at")
                    .ok()
                    .flatten()
            });
        items.push(json!({
            "name": name,
            "store_path": store_path,
            "updated_by": updated_by,
            "updated_at": updated_at,
            "object_exists": object_exists,
            "nar_size": nar_size,
            "created_at": created_at,
            "broken": !object_exists,
        }));
    }

    let total = items.len();
    Ok(Json(json!({
        "items": items,
        "total": total,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_prefers_higher_versions_and_release_over_prerelease() {
        let now = Utc::now();
        let mut tags = vec![
            ("v0.9.0", now),
            ("v1.0.0-alpha.1", now),
            ("v1.0.0-beta.2", now),
            ("v1.0.0-beta.10", now),
            ("v1.0.0", now),
            ("v2.1.0", now),
            ("v1.10.0", now),
            ("nightly-20261217", now),
        ];
        tags.sort_by(|(ta, ca), (tb, cb)| compare_version_tags_desc(ta, *ca, tb, *cb));
        let ordered: Vec<&str> = tags.into_iter().map(|(t, _)| t).collect();
        assert_eq!(
            ordered,
            vec![
                "v2.1.0",
                "v1.10.0",
                "v1.0.0",
                "v1.0.0-beta.10",
                "v1.0.0-beta.2",
                "v1.0.0-alpha.1",
                "v0.9.0",
                "nightly-20261217",
            ]
        );
    }
}
