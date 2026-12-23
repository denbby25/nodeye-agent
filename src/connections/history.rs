use super::flow::Flow;
use sqlx::{SqliteConnection, SqlitePool};
use std::collections::HashSet;

const MAX_ROWS: i64 = 500_000;
const RETENTION: i64 = 30 * 86_400_000_000;

pub(super) enum Event {
    Begin,
    Observed(Flow, &'static str, i64),
    End,
}

#[derive(Default)]
pub(super) struct Writer {
    pub revision: i64,
    missing: HashSet<i64>,
}

#[derive(sqlx::FromRow)]
struct Active {
    id: i64,
    kernel_state: String,
    status: String,
    outcome: String,
    expires: Option<i64>,
}

impl Writer {
    fn advance(&mut self, now: i64) -> i64 {
        self.revision = now.max(self.revision + 1);
        self.revision
    }

    async fn observe(
        &mut self,
        db: &mut SqliteConnection,
        flow: &Flow,
        direction: &str,
        now: i64,
    ) -> Result<(), sqlx::Error> {
        let key = flow.key();
        let prior: Option<Active> = sqlx::query_as(
            "SELECT id,kernel_state,status,outcome,expires FROM connection WHERE flow=?",
        )
        .bind(&key)
        .fetch_optional(&mut *db)
        .await?;
        let state = flow.kernel_state();
        let expires = flow.timeout.map(|s| now + i64::from(s) * 1_000_000);
        if let Some(old) = prior {
            self.missing.remove(&old.id);
            let expired = old.expires.is_some_and(|t| now >= t) && flow.timeout.unwrap_or(0) == 0;
            let (status, outcome) = if matches!(old.status.as_str(), "failed" | "closed") {
                (old.status.as_str(), old.outcome.as_str())
            } else {
                flow.classify(Some(&old.status), expired)
            };
            if old.kernel_state == state && old.status == status {
                if flow.destroy {
                    // The kernel may keep TIME_WAIT for minutes. Expiring that
                    // entry must not extend the observed duration of a TCP session.
                    sqlx::query("UPDATE connection SET flow=NULL WHERE id=?")
                        .bind(old.id)
                        .execute(db)
                        .await?;
                }
                return Ok(());
            }
            sqlx::query("UPDATE connection SET revision=?,flow=?,kernel_state=?,status=?,outcome=?,expires=? WHERE id=?")
                .bind(self.advance(now)).bind((!flow.destroy).then_some(key)).bind(state)
                .bind(status).bind(outcome).bind(expires).bind(old.id).execute(db).await?;
        } else if !flow.destroy {
            let (status, outcome) = flow.classify(None, false);
            let src = flow.original.source;
            let dst = flow.original.destination;
            let snat = (flow.reply.destination != src).then_some(flow.reply.destination);
            let dnat = (flow.reply.source != dst).then_some(flow.reply.source);
            sqlx::query(
                "INSERT INTO connection
                (id,revision,flow,source,source_port,destination,destination_port,translated_source,
                 translated_source_port,translated_destination,translated_destination_port,
                 direction,protocol,status,kernel_state,outcome,expires)
                VALUES (?1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            )
            .bind(self.advance(now))
            .bind(key)
            .bind(src.ip().to_string())
            .bind(src.port())
            .bind(dst.ip().to_string())
            .bind(dst.port())
            .bind(snat.map(|v| v.ip().to_string()))
            .bind(snat.map(|v| v.port()))
            .bind(dnat.map(|v| v.ip().to_string()))
            .bind(dnat.map(|v| v.port()))
            .bind(direction)
            .bind(flow.protocol())
            .bind(status)
            .bind(state)
            .bind(outcome)
            .bind(expires)
            .execute(db)
            .await?;
        }
        Ok(())
    }

    pub async fn apply(&mut self, db: &SqlitePool, batch: &[Event]) -> Result<(), sqlx::Error> {
        let mut tx = db.begin().await?;
        for event in batch {
            match event {
                Event::Begin => {
                    // Only a complete dump can retire an unseen active row.
                    self.missing = sqlx::query_scalar::<_, i64>(
                        "SELECT id FROM connection WHERE flow IS NOT NULL",
                    )
                    .fetch_all(&mut *tx)
                    .await?
                    .into_iter()
                    .collect();
                }
                Event::Observed(flow, direction, now) => {
                    self.observe(&mut tx, flow, direction, *now).await?
                }
                Event::End => {
                    let now = chrono::Utc::now().timestamp_micros();
                    for (i, id) in std::mem::take(&mut self.missing).into_iter().enumerate() {
                        if i > 0 && i % 256 == 0 {
                            tx.commit().await?;
                            tx = db.begin().await?;
                        }
                        sqlx::query("UPDATE connection SET flow=NULL,
                            revision=CASE WHEN status IN ('pending','established') THEN ? ELSE revision END,
                            outcome=CASE status WHEN 'established' THEN 'Established then closed'
                                WHEN 'pending' THEN 'Inconclusive' ELSE outcome END,
                            status=CASE WHEN status IN ('pending','established') THEN 'closed' ELSE status END
                            WHERE id=? AND flow IS NOT NULL")
                            .bind(self.advance(now)).bind(id).execute(&mut *tx).await?;
                    }
                }
            }
        }
        trim(&mut tx, MAX_ROWS).await?;
        tx.commit().await
    }
}

async fn trim(db: &mut SqliteConnection, limit: i64) -> Result<(), sqlx::Error> {
    let retained: i64 = sqlx::query_scalar("SELECT retained FROM retention")
        .fetch_one(&mut *db)
        .await?;
    if retained > limit {
        sqlx::query("DELETE FROM connection WHERE revision IN (SELECT revision FROM connection ORDER BY revision LIMIT ?)")
            .bind(retained-limit).execute(db).await?;
    }
    Ok(())
}

pub(super) async fn prune(db: &SqlitePool, now: i64) -> Result<(), sqlx::Error> {
    loop {
        let deleted = sqlx::query(
            "DELETE FROM connection WHERE revision IN
            (SELECT revision FROM connection WHERE revision < ? ORDER BY revision LIMIT 1000)",
        )
        .bind(now - RETENTION)
        .execute(db)
        .await?
        .rows_affected();
        if deleted < 1000 {
            return Ok(());
        }
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::{
        flow::{Interfaces, Tuple},
        open, query,
    };
    use nodeye_agent::protocol::ReadNetworkConnections;

    fn flow(id: u32, tcp: Option<u8>) -> Flow {
        let source = "10.5.0.64:41567".parse().unwrap();
        let destination = "10.5.0.59:60000".parse().unwrap();
        Flow {
            kernel_id: id,
            zone: 0,
            original: Tuple {
                source,
                destination,
            },
            reply: Tuple {
                source: "172.17.0.3:80".parse().unwrap(),
                destination: source,
            },
            tcp,
            seen_reply: !matches!(tcp, None | Some(1)),
            assured: tcp == Some(3),
            destroy: false,
            timeout: Some(120),
        }
    }

    fn event(id: u32, state: u8, now: i64) -> Event {
        Event::Observed(flow(id, Some(state)), "inbound", now)
    }

    fn recent() -> ReadNetworkConnections {
        ReadNetworkConnections {
            seconds: 300,
            ..Default::default()
        }
    }

    #[test]
    fn directions_follow_original_and_translated_endpoints() {
        let mut interfaces = Interfaces::default();
        for address in ["10.5.0.59", "172.17.0.1", "2001:db8::1"] {
            interfaces.local.insert(address.parse().unwrap());
        }
        interfaces.broadcasts.insert("10.5.0.255".parse().unwrap());
        interfaces.bridges.push((
            "172.17.0.1".parse().unwrap(),
            "255.255.0.0".parse().unwrap(),
        ));
        let mut f = flow(1, Some(1));
        assert_eq!(interfaces.direction(&f), Some("inbound"));
        for source in [
            "172.17.0.4:1",
            "127.0.0.1:1",
            "224.0.0.1:1",
            "10.5.0.255:1",
            "[ff02::1]:1",
        ] {
            f.original.source = source.parse().unwrap();
            assert_eq!(interfaces.direction(&f), None);
        }
        f.original.source = "172.17.0.4:1".parse().unwrap();
        f.original.destination = "203.0.113.5:443".parse().unwrap();
        f.reply.source = f.original.destination;
        f.reply.destination = "10.5.0.59:5".parse().unwrap();
        assert_eq!(interfaces.direction(&f), Some("outbound"));
        f.original.source = "[2001:db8::1]:50000".parse().unwrap();
        f.original.destination = "[2001:db8::2]:65535".parse().unwrap();
        f.reply.source = f.original.destination;
        f.reply.destination = f.original.source;
        assert_eq!(interfaces.direction(&f), Some("outbound"));
    }

    #[test]
    fn interface_prefixes_only_register_directed_ipv4_broadcasts() {
        for (address, mask, broadcast, valid) in [
            ("192.0.2.10", "255.255.255.255", "192.0.2.10", false),
            ("192.0.2.10", "255.255.255.254", "192.0.2.11", false),
            ("192.0.2.10", "255.255.255.252", "192.0.2.11", true),
            ("192.0.2.10", "255.255.255.0", "192.0.2.255", true),
            ("192.0.2.10", "255.255.0.0", "192.0.255.255", true),
            ("192.0.2.10", "255.255.255.0", "192.0.2.10", false),
            ("2001:db8::1", "ffff:ffff:ffff:ffff::", "2001:db8::1", false),
        ] {
            let address = address.parse().unwrap();
            let mask = mask.parse().unwrap();
            let broadcast = broadcast.parse().unwrap();
            let mut interfaces = Interfaces::default();
            interfaces.add_address(address, Some(mask), Some(broadcast));
            assert!(interfaces.local.contains(&address));
            assert_eq!(interfaces.broadcasts.contains(&broadcast), valid);
        }
    }

    #[test]
    fn local_host_route_remains_unicast_when_reported_as_broadcast() {
        let host = "192.0.2.10".parse().unwrap();
        let mut interfaces = Interfaces::default();
        interfaces.local.insert(host);
        interfaces.broadcasts.insert(host);
        interfaces
            .broadcasts
            .insert("198.51.100.255".parse().unwrap());

        let mut f = flow(1, Some(3));
        f.original = Tuple {
            source: "198.51.100.20:55540".parse().unwrap(),
            destination: "192.0.2.10:6622".parse().unwrap(),
        };
        f.reply = Tuple {
            source: f.original.destination,
            destination: f.original.source,
        };
        assert_eq!(interfaces.direction(&f), Some("inbound"));

        std::mem::swap(&mut f.original, &mut f.reply);
        assert_eq!(interfaces.direction(&f), Some("outbound"));

        f.original.destination = "198.51.100.255:6622".parse().unwrap();
        f.reply.source = f.original.destination;
        assert_eq!(interfaces.direction(&f), None);
    }

    #[tokio::test]
    async fn tracks_handshakes_retransmissions_nat_udp_and_missed_destroys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        let db = open(&path).await.unwrap();
        let mut writer = Writer::default();
        let now = chrono::Utc::now().timestamp_micros() - 150_000_000;
        writer
            .apply(
                &db,
                &[
                    event(1, 1, now),
                    event(2, 1, now),
                    event(3, 1, now),
                    event(4, 1, now),
                ],
            )
            .await
            .unwrap();
        let initial = writer.revision;
        writer.apply(&db, &[event(2, 1, now + 100)]).await.unwrap();
        assert_eq!(writer.revision, initial);
        let destroy = |id, at| {
            Event::Observed(
                Flow {
                    destroy: true,
                    timeout: None,
                    ..flow(id, Some(1))
                },
                "inbound",
                at,
            )
        };
        writer
            .apply(
                &db,
                &[
                    event(1, 3, now + 100),
                    event(1, 8, now + 200),
                    Event::Observed(
                        Flow {
                            destroy: true,
                            seen_reply: false,
                            ..flow(2, Some(8))
                        },
                        "inbound",
                        now + 300,
                    ),
                    destroy(4, now + 400),
                    destroy(4, now + 500),
                    destroy(3, now + 121_000_000),
                    event(5, 8, now + 122_000_000),
                    Event::Observed(flow(6, None), "outbound", now + 123_000_000),
                    Event::Observed(
                        Flow {
                            seen_reply: true,
                            ..flow(6, None)
                        },
                        "outbound",
                        now + 124_000_000,
                    ),
                ],
            )
            .await
            .unwrap();
        let p = query::read(&db, recent()).await.unwrap();
        assert_eq!(
            p.rows.iter().map(|r| r.status.as_str()).collect::<Vec<_>>(),
            [
                "replied",
                "closed",
                "timed_out",
                "closed",
                "failed",
                "closed"
            ]
        );
        assert_eq!(p.rows[1].outcome, "Inconclusive");
        assert_eq!(p.rows[3].outcome, "Inconclusive");
        assert_eq!(p.rows[5].outcome, "Established then closed");
        assert_eq!(p.rows[5].kernel_state, "CLOSE");
        for (search, count) in [
            ("41567", 0),
            ("60000", 5),
            ("80", 5),
            ("172.17.0.3", 5),
            ("10.5.", 5),
        ] {
            let page = query::read(
                &db,
                ReadNetworkConnections {
                    direction: "inbound".into(),
                    search: search.into(),
                    ..recent()
                },
            )
            .await
            .unwrap();
            assert_eq!(page.rows.len(), count);
        }
        writer
            .apply(&db, &[event(7, 3, now + 125_000_000), Event::Begin])
            .await
            .unwrap();
        db.close().await;
        let db = open(&path).await.unwrap();
        assert_eq!(
            query::read(&db, recent()).await.unwrap().rows[0].status,
            "established"
        );
        writer
            .apply(&db, &[Event::Begin, Event::End])
            .await
            .unwrap();
        assert_eq!(
            query::read(&db, recent()).await.unwrap().rows[0].status,
            "closed"
        );
    }

    #[tokio::test]
    async fn exclusive_cursors_cover_moves_filter_removals_and_bursts() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(&dir.path().join("history")).await.unwrap();
        let mut writer = Writer::default();
        let now = chrono::Utc::now().timestamp_micros();
        let batch = |start, end| (start..end).map(|id| event(id, 1, now)).collect::<Vec<_>>();
        writer.apply(&db, &batch(1, 81)).await.unwrap();
        let head = query::read(&db, recent()).await.unwrap();
        assert!(head.more);
        let cursor = head.rows.last().unwrap().revision;
        writer
            .apply(
                &db,
                &[event(1, 3, now), event(80, 8, now), event(81, 1, now)],
            )
            .await
            .unwrap();
        let delta = query::read(
            &db,
            ReadNetworkConnections {
                after: Some(head.revision),
                status: "pending".into(),
                ..recent()
            },
        )
        .await
        .unwrap();
        assert_eq!(delta.removed.len(), 2);
        assert_eq!(delta.rows.len(), 1);
        let older = query::read(
            &db,
            ReadNetworkConnections {
                before: Some(cursor),
                ..recent()
            },
        )
        .await
        .unwrap();
        assert!(!older.more);
        let changes = query::read(
            &db,
            ReadNetworkConnections {
                after: Some(head.revision),
                ..recent()
            },
        )
        .await
        .unwrap();
        let ids: HashSet<_> = head
            .rows
            .iter()
            .chain(&older.rows)
            .chain(&changes.rows)
            .map(|r| r.id)
            .collect();
        assert_eq!(ids.len(), 81);
        writer.apply(&db, &batch(82, 130)).await.unwrap();
        let burst = query::read(
            &db,
            ReadNetworkConnections {
                after: Some(changes.revision),
                ..recent()
            },
        )
        .await
        .unwrap();
        assert!(burst.reset && burst.more);
        assert_eq!(burst.rows.len(), 40);
        assert_eq!(burst.rows[0].revision, writer.revision);
    }

    #[tokio::test]
    async fn expires_oldest_in_batches_and_reuses_space() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(&dir.path().join("history")).await.unwrap();
        let now = chrono::Utc::now().timestamp_micros();
        let mut writer = Writer::default();
        writer
            .apply(
                &db,
                &[
                    event(1, 3, now - RETENTION - 1),
                    event(2, 1, now - RETENTION),
                    event(3, 1, now - 400_000_000),
                    event(4, 1, now),
                ],
            )
            .await
            .unwrap();
        prune(&db, now).await.unwrap();
        let retained =
            || sqlx::query_scalar::<_, i64>("SELECT retained FROM retention").fetch_one(&db);
        assert_eq!(retained().await.unwrap(), 3);
        assert_eq!(query::read(&db, recent()).await.unwrap().rows.len(), 1);
        let hour = ReadNetworkConnections {
            seconds: 3600,
            ..recent()
        };
        assert_eq!(query::read(&db, hour).await.unwrap().rows.len(), 2);
        trim(&mut db.acquire().await.unwrap(), 1).await.unwrap();
        assert_eq!(retained().await.unwrap(), 1);
        assert_eq!(query::read(&db, recent()).await.unwrap().rows[0].id, now);
    }
}
