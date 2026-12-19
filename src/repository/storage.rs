use std::collections::HashMap;

use nodeye_agent::protocol::{ReadStorageScan, StorageScan};
use nodeye_monitoring::activity::valid_storage_request;
use prost::Message;
use sqlx::QueryBuilder;

use super::Repository;

// Directory keys are relative, including "" for the mount root.
pub(crate) const LARGEST: &str = "/";

impl Repository {
    pub(crate) async fn scan_revisions(&self) -> Result<HashMap<String, i64>, sqlx::Error> {
        Ok(sqlx::query_as("SELECT mount, revision FROM storage_scan")
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .collect())
    }

    pub(crate) async fn stage_listings(
        &self,
        mount: &str,
        revision: i64,
        listings: &[(String, Vec<u8>)],
    ) -> Result<(), sqlx::Error> {
        QueryBuilder::new("INSERT INTO storage_listing (mount,revision,directory,listing) ")
            .push_values(listings, |mut row, (path, listing)| {
                row.push_bind(mount)
                    .push_bind(revision)
                    .push_bind(path)
                    .push_bind(listing);
            })
            .build()
            .persistent(false)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn publish_scan(&self, mount: &str, revision: i64) -> Result<(), sqlx::Error> {
        sqlx::query("INSERT OR REPLACE INTO storage_scan (mount,revision) VALUES (?,?)")
            .bind(mount)
            .bind(revision)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn prune_scans(&self, mount: &str) -> Result<(), sqlx::Error> {
        loop {
            let result = sqlx::query(
                "DELETE FROM storage_listing WHERE (mount,revision,directory) IN
                (SELECT mount,revision,directory FROM storage_listing WHERE mount=? AND revision !=
                coalesce((SELECT revision FROM storage_scan WHERE mount=?),0) LIMIT 128)",
            )
            .bind(mount)
            .bind(mount)
            .execute(&self.pool)
            .await?;
            if result.rows_affected() < 128 {
                return Ok(());
            }
        }
    }

    pub(super) async fn storage_page(
        &self,
        request: ReadStorageScan,
    ) -> Result<Option<StorageScan>, sqlx::Error> {
        if !valid_storage_request(&request) {
            return Ok(None);
        }
        let key = if request.largest {
            LARGEST
        } else {
            &request.directory
        };
        let saved = sqlx::query_as::<_, (i64, Option<Vec<u8>>)>(
            "SELECT s.revision,l.listing FROM storage_scan s LEFT JOIN storage_listing l
             ON l.mount=s.mount AND l.revision=s.revision AND l.directory=? WHERE s.mount=?",
        )
        .bind(key)
        .bind(request.mount)
        .fetch_optional(&self.pool)
        .await?;
        let Some((revision, listing)) = saved else {
            return Ok(Some(StorageScan::default()));
        };
        let Some(listing) = listing else {
            return Ok(Some(StorageScan {
                revision,
                missing: true,
                ..Default::default()
            }));
        };
        let mut scan = StorageScan::decode(listing.as_slice())
            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        scan.revision = revision;
        scan.total = scan.rows.len() as u32;
        if !request.largest {
            scan.breakdown = scan.rows.iter().take(8).cloned().collect();
        }
        if request.ascending {
            scan.rows.reverse();
        }
        scan.rows = scan
            .rows
            .into_iter()
            .skip(request.offset as usize)
            .take(request.limit as usize)
            .collect();
        Ok(Some(scan))
    }
}
