use nodeye_agent::protocol::{
    ConnectionObservation, NetworkConnection, NetworkConnections, ReadNetworkConnections,
};
use nodeye_monitoring::activity::CONNECTION_LIMIT;
use sqlx::{QueryBuilder, Row, Sqlite, SqliteConnection, SqlitePool, sqlite::SqliteRow};

fn connection(row: SqliteRow, events: bool) -> Result<NetworkConnection, sqlx::Error> {
    let id = row.try_get("id")?;
    let revision = row.try_get("revision")?;
    Ok(NetworkConnection {
        id,
        revision,
        first_millis: if events {
            row.try_get::<Option<i64>, _>("connection_id")?
                .unwrap_or(id)
        } else {
            id
        } / 1000,
        last_millis: if events {
            row.try_get("received")?
        } else {
            revision
        } / 1000,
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
        history: Vec::new(),
    })
}

async fn attach_history(
    db: &mut SqliteConnection,
    rows: &mut [NetworkConnection],
    events: bool,
) -> Result<(), sqlx::Error> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut sql = QueryBuilder::<Sqlite>::new(if events {
        "SELECT e.revision, o.status, o.observed FROM connection_event e
             JOIN connection_observation o ON o.connection_id=e.connection_id WHERE e.revision IN ("
    } else {
        "SELECT connection_id, status, observed FROM connection_observation WHERE connection_id IN ("
    });
    let mut ids = sql.separated(",");
    let mut by_id = std::collections::HashMap::with_capacity(rows.len());
    for row in rows {
        ids.push_bind(row.id);
        by_id.insert(row.id, row);
    }
    let observations = sql
        .push(") ORDER BY 1, 3")
        .build_query_as::<(i64, String, i64)>()
        .fetch_all(db)
        .await?;
    for (id, status, observed) in observations {
        if let Some(row) = by_id.get_mut(&id) {
            row.history.push(ConnectionObservation {
                status,
                observed_millis: observed / 1000,
            });
        }
    }
    Ok(())
}

fn selection(q: &ReadNetworkConnections, floor: i64, removed: bool) -> QueryBuilder<Sqlite> {
    let mut sql = QueryBuilder::<Sqlite>::new(if q.connection_events {
        "SELECT revision AS id, * FROM connection_event"
    } else if removed {
        "SELECT id FROM connection"
    } else {
        "SELECT * FROM connection"
    });
    sql.push(" WHERE revision >= ").push_bind(floor);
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
    if !q.connection_events
        && q.include_history
        && matches!(q.status.as_str(), "pending" | "established" | "unreplied")
    {
        sql.push(" AND (status = ").push_bind(&q.status)
            .push(" OR EXISTS (SELECT 1 FROM connection_observation WHERE connection_id = connection.id AND status = ")
            .push_bind(&q.status).push(")");
        if q.status == "established" {
            // Older connections can have a definitive outcome but no timestamped transitions.
            sql.push(" OR outcome = 'Established then closed'");
        }
        sql.push(")");
    } else if !q.status.is_empty() {
        sql.push(if removed {
            " AND status <> "
        } else {
            " AND status = "
        })
        .push_bind(&q.status);
    }
    let search = q.search.trim();
    if let Ok(port) = search.parse::<u16>() {
        sql.push(" AND (destination_port = ")
            .push_bind(port)
            .push(" OR translated_destination_port = ")
            .push_bind(port);
        if q.include_history {
            sql.push(" OR source_port = ")
                .push_bind(port)
                .push(" OR translated_source_port = ")
                .push_bind(port);
        }
        sql.push(")");
    } else if !search.is_empty() {
        let ip = search.parse::<std::net::IpAddr>();
        sql.push(" AND (");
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
    // Read live changes from the cursor forward so a burst cannot skip a
    // connection or force the client to discard pages it has already loaded.
    sql.push(
        if (q.connection_events || q.include_history) && q.after.is_some() {
            " ORDER BY revision ASC LIMIT "
        } else {
            " ORDER BY revision DESC LIMIT "
        },
    )
    .push_bind((CONNECTION_LIMIT + 1) as i64);
    sql
}

pub(super) async fn read(
    pool: &SqlitePool,
    mut q: ReadNetworkConnections,
) -> Result<NetworkConnections, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let (oldest, mut revision): (i64,i64) = sqlx::query_as(if q.connection_events {
        "SELECT coalesce((SELECT min(revision) FROM connection_event),0), coalesce((SELECT max(revision) FROM connection_event),0)"
    } else {
        "SELECT coalesce((SELECT min(revision) FROM connection),0), coalesce((SELECT max(revision) FROM connection),0)"
    }).fetch_one(&mut *tx).await?;
    let floor =
        oldest.max(chrono::Utc::now().timestamp_micros() - i64::from(q.seconds) * 1_000_000);
    // Status transitions can remove a displayed row. Keep removals bounded
    // and read them in the same snapshot as the page and high-water mark.
    let mut removed = if !q.connection_events
        && !q.include_history
        && q.after.is_some()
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
    if !q.connection_events
        && let Some(after) = q.after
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
        .try_map(|row| connection(row, q.connection_events))
        .fetch_all(&mut *tx)
        .await?;
    let mut more = result.len() > CONNECTION_LIMIT;
    result.truncate(CONNECTION_LIMIT);
    if (q.connection_events || q.include_history) && q.after.is_some() {
        result.reverse();
        if more {
            // Advance only through delivered changes. The older-page cursor
            // still belongs to the original, newest-first history request.
            revision = result[0].revision;
            more = false;
        }
    } else if more && q.after.is_some() {
        reset = true;
        removed.clear();
    }
    if q.include_history {
        attach_history(&mut tx, &mut result, q.connection_events).await?;
    }
    tx.commit().await?;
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
