use super::Events;
use nodeye_agent::protocol::ServerEvent;
use sqlx::SqliteConnection;
use std::sync::atomic::Ordering;

// Expiration has already updated the per-category counts in this transaction.
async fn trim(db: &mut SqliteConnection) -> Result<u64, sqlx::Error> {
    let mut removed = 0;
    let excess = sqlx::query_as::<_, (String, i64)>(
        "SELECT category, retained - max_rows FROM event_limit WHERE retained > max_rows",
    )
    .fetch_all(&mut *db)
    .await?;
    for (category, count) in excess {
        removed += sqlx::query(
            "DELETE FROM event WHERE id IN (
                SELECT id FROM event WHERE category=? ORDER BY observed,id LIMIT ?
            )",
        )
        .bind(category)
        .bind(count.min(1_000 - removed as i64))
        .execute(&mut *db)
        .await?
        .rows_affected();
        if removed >= 1_000 {
            break;
        }
    }
    Ok(removed)
}

// Only accepted writes reach here, including increments to a grouped row.
pub(super) async fn record(db: &mut SqliteConnection, e: &ServerEvent) -> Result<(), sqlx::Error> {
    match e.category.as_str() {
        "failed_login" => {
            sqlx::query(
                "INSERT INTO failed_login_minute(minute,observed,attempts) VALUES(?1/60000,?1,1)
                 ON CONFLICT(minute) DO UPDATE SET attempts=attempts+1,
                    observed=max(observed,excluded.observed)",
            )
            .bind(e.observed_at_millis)
            .execute(db)
            .await?;
        }
        "blocked_ip" if !e.ip.is_empty() => {
            sqlx::query(
                "INSERT INTO blocked_address(ip,observed) VALUES(?,?)
                 ON CONFLICT(ip) DO UPDATE SET observed=excluded.observed
                 WHERE excluded.observed>observed",
            )
            .bind(&e.ip)
            .bind(e.observed_at_millis)
            .execute(db)
            .await?;
        }
        _ => {}
    }
    Ok(())
}

impl Events {
    pub(crate) async fn prune_batch(&self, now: i64) -> Result<u64, sqlx::Error> {
        let cutoff = now - i64::from(self.days) * 86_400_000;
        let mut tx = self.db.begin().await?;
        let mut removed = 0;
        for query in [
            "DELETE FROM event WHERE id IN (SELECT id FROM event WHERE observed<? LIMIT 1000)",
            "DELETE FROM failed_login_minute WHERE minute IN (
                SELECT minute FROM failed_login_minute WHERE minute<=?1/60000 AND observed<?1 LIMIT 1000
            )",
            "DELETE FROM blocked_address WHERE ip IN (
                SELECT ip FROM blocked_address WHERE observed<? LIMIT 1000
            )",
        ] {
            let deleted = sqlx::query(query)
                .bind(cutoff)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            removed += deleted;
        }
        removed += trim(&mut tx).await?;
        tx.commit().await?;
        if removed > 0 {
            self.revision.fetch_add(1, Ordering::Relaxed);
        }
        Ok(removed)
    }
}
