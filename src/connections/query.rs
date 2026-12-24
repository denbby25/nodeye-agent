use nodeye_agent::protocol::{NetworkConnection, NetworkConnections, ReadNetworkConnections};
use nodeye_monitoring::activity::CONNECTION_LIMIT;
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool, sqlite::SqliteRow};

fn connection(row: SqliteRow) -> Result<NetworkConnection, sqlx::Error> {
    let id = row.try_get("id")?;
    let revision = row.try_get("revision")?;
    Ok(NetworkConnection {
        id,
        revision,
        first_millis: id / 1000,
        last_millis: revision / 1000,
        source: row.try_get("source")?,
        source_port: row.try_get("source_port")?,
        destination: row.try_get("destination")?,
        destination_port: row.try_get("destination_port")?,
        translated_source: row.try_get("translated_source")?,
        translated_source_port: row.try_get("translated_source_port")?,
        translated_destination: row.try_get("translated_destination")?,
        translated_destination_port: row.try_get("translated_destination_port")?,
        protocol: row.try_get("protocol")?,
        direction: row.try_get("direction")?,
        direction_unknown: row
            .try_get::<Option<bool>, _>("direction_unknown")?
            .unwrap_or(false),
        kernel_state: row.try_get("kernel_state")?,
        status: row.try_get("status")?,
        outcome: row.try_get("outcome")?,
    })
}

fn selection(q: &ReadNetworkConnections, floor: i64, removed: bool) -> QueryBuilder<Sqlite> {
    let mut sql = QueryBuilder::<Sqlite>::new(if removed { "SELECT id" } else { "SELECT *" });
    sql.push(" FROM connection WHERE revision >= ")
        .push_bind(floor);
    if let Some(before) = q.before {
        sql.push(" AND revision < ").push_bind(before);
    }
    if let Some(after) = q.after {
        sql.push(" AND revision > ").push_bind(after);
        if removed {
            // Newly created rows cannot be in the client's previous window.
            sql.push(" AND id <= ").push_bind(after);
        }
    }
    if !q.direction.is_empty() {
        sql.push(" AND direction_unknown IS NOT 1 AND direction = ")
            .push_bind(&q.direction);
    }
    if !q.status.is_empty() {
        sql.push(if removed {
            " AND status <> "
        } else {
            " AND status = "
        })
        .push_bind(&q.status);
    }
    let search = q.search.trim();
    if !search.is_empty() {
        let ip = search.parse::<std::net::IpAddr>();
        sql.push(" AND (");
        let numeric = search.bytes().all(|b| b.is_ascii_digit());
        let pattern = format!("%{search}%");
        if numeric {
            sql.push("destination_port LIKE ")
                .push_bind(pattern.clone())
                .push(" OR translated_destination_port LIKE ")
                .push_bind(pattern.clone())
                .push(" OR ");
        }
        for (i, column) in [
            "source",
            "destination",
            "translated_source",
            "translated_destination",
        ]
        .into_iter()
        .enumerate()
        {
            if i != 0 {
                sql.push(" OR ");
            }
            if let Ok(ip) = ip {
                sql.push(column).push(" = ").push_bind(ip.to_string());
            } else if numeric {
                sql.push(column).push(" LIKE ").push_bind(pattern.clone());
            } else {
                sql.push("instr(")
                    .push(column)
                    .push(",")
                    .push_bind(search.to_ascii_lowercase())
                    .push(") > 0");
            }
        }
        sql.push(")");
    }
    sql.push(" ORDER BY revision DESC LIMIT ")
        .push_bind((CONNECTION_LIMIT + 1) as i64);
    sql
}

pub(super) async fn read(
    pool: &SqlitePool,
    mut q: ReadNetworkConnections,
) -> Result<NetworkConnections, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let revision: i64 = sqlx::query_scalar("SELECT coalesce(max(revision),0) FROM connection")
        .fetch_one(&mut *tx)
        .await?;
    let oldest: i64 = sqlx::query_scalar("SELECT coalesce(min(revision),0) FROM connection")
        .fetch_one(&mut *tx)
        .await?;
    let floor =
        oldest.max(chrono::Utc::now().timestamp_micros() - i64::from(q.seconds) * 1_000_000);
    // Status transitions can remove a displayed row. Keep removals bounded
    // and read them in the same snapshot as the page and high-water mark.
    let mut removed = if q.after.is_some()
        && matches!(q.status.as_str(), "pending" | "established" | "unreplied")
    {
        selection(&q, floor, true)
            .build_query_scalar::<i64>()
            .fetch_all(&mut *tx)
            .await?
    } else {
        Vec::new()
    };
    let mut reset = q.after.is_some_and(|a| a > revision) || removed.len() > CONNECTION_LIMIT;
    if let Some(after) = q.after
        && (!q.direction.is_empty() || q.search.trim().parse::<u16>().is_ok())
    {
        let corrected: i64 = sqlx::query_scalar("SELECT direction_revision FROM retention")
            .fetch_one(&mut *tx)
            .await?;
        reset |= corrected > after;
    }
    if reset {
        q.after = None;
        removed.clear();
    }
    let mut result = selection(&q, floor, false)
        .build()
        .try_map(connection)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let more = result.len() > CONNECTION_LIMIT;
    if more && q.after.is_some() {
        // A full head already contains the newest matching rows. Its last
        // revision is the next exclusive cursor even after a large burst.
        reset = true;
        removed.clear();
    }
    result.truncate(CONNECTION_LIMIT);
    Ok(NetworkConnections {
        rows: result,
        revision,
        floor,
        more,
        reset,
        removed,
        ..Default::default()
    })
}
