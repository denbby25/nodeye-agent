use super::Events;
use nodeye_agent::protocol::ServerEvent;
use sqlx::SqliteConnection;
use std::sync::atomic::Ordering;

// Run before collection starts and inside each write transaction. Startup can
// encounter older databases above the limit, so keep each delete bounded.
pub(super) async fn trim(db: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    while let Some((category, excess)) = sqlx::query_as::<_, (String, i64)>(
        "SELECT category, min(retained - max_rows, 1000)
         FROM event_limit WHERE retained > max_rows LIMIT 1",
    )
    .fetch_optional(&mut *db)
    .await?
    {
        sqlx::query(
            "DELETE FROM event WHERE id IN (
                SELECT id FROM event WHERE category=? ORDER BY observed,id LIMIT ?
            )",
        )
        .bind(category)
        .bind(excess)
        .execute(&mut *db)
        .await?;
    }
    Ok(())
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
    pub(super) async fn prune(&self) -> Result<(), sqlx::Error> {
        let cutoff = self.cutoff();
        loop {
            let mut tx = self.db.begin().await?;
            let mut changed = false;
            let mut more = false;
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
                changed |= deleted > 0;
                more |= deleted == 1000;
            }
            tx.commit().await?;
            if changed {
                self.revision.fetch_add(1, Ordering::Relaxed);
            }
            if !more {
                return Ok(());
            }
        }
    }
}
