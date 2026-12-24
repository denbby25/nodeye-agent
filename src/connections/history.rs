use super::flow::Flow;
use sqlx::{SqliteConnection, SqlitePool};
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};

pub(super) enum Event {
    Begin,
    Observed(Flow, &'static str, i64),
    End,
}

#[derive(Default)]
pub(super) struct Writer {
    pub revision: i64,
    missing: HashSet<i64>,
    history_start: Arc<AtomicI64>,
}

#[derive(sqlx::FromRow)]
struct Active {
    id: i64,
    kernel_state: String,
    status: String,
    outcome: String,
    expires: Option<i64>,
    direction: String,
    direction_unknown: Option<bool>,
    socket_key: Option<String>,
}

// A SYN or SYN-ACK establishes the initiator. A midstream entry may
// instead begin with a reply, even when conntrack marks it ASSURED.
async fn resolve(
    db: &mut SqliteConnection,
    flow: &Flow,
    orientation: &str,
    prior: Option<&Active>,
) -> Result<Option<String>, sqlx::Error> {
    if let Some(old) = prior {
        if old.direction_unknown == Some(false)
            || matches!(old.kernel_state.as_str(), "SYN_SENT" | "SYN_RECV")
        {
            return Ok(Some(old.direction.clone()));
        }
        if flow.destroy || matches!(flow.tcp, Some(4..=8)) {
            return Ok((old.direction_unknown != Some(true)).then(|| old.direction.clone()));
        }
    }
    if flow.tcp.is_none() || matches!(flow.tcp, Some(1 | 2)) || flow.translated() {
        return Ok(Some(orientation.to_owned()));
    }
    let Some(socket) = &flow.socket else {
        return Ok(None);
    };
    // A recreated conntrack entry can have a new id and reversed tuples.
    // Never transfer evidence based on a reused port or tuple alone.
    let previous = sqlx::query_scalar::<_, String>(
        "SELECT direction FROM connection WHERE socket_key=? AND direction_unknown=0
         ORDER BY revision DESC LIMIT 1",
    )
    .bind(&socket.key)
    .fetch_optional(db)
    .await?;
    Ok(previous.or_else(|| socket.direction.map(String::from)))
}

impl Writer {
    pub(super) fn new(history_start: Arc<AtomicI64>) -> Self {
        Self {
            history_start,
            ..Default::default()
        }
    }

    fn advance(&mut self, now: i64) -> i64 {
        self.revision = now.max(self.revision + 1);
        self.revision
    }

    async fn observe(
        &mut self,
        db: &mut SqliteConnection,
        flow: &Flow,
        orientation: &str,
        now: i64,
    ) -> Result<(), sqlx::Error> {
        let key = flow.key();
        let prior: Option<Active> = sqlx::query_as(
            "SELECT id,kernel_state,status,outcome,expires,direction,direction_unknown,socket_key FROM connection WHERE flow=?",
        )
        .bind(&key)
        .fetch_optional(&mut *db)
        .await?;
        let resolved = resolve(db, flow, orientation, prior.as_ref()).await?;
        let unknown = resolved.is_none();
        let direction = resolved.as_deref().unwrap_or(orientation);
        let socket_key = flow.socket.as_ref().map(|s| s.key.as_str());
        // Keep the raw kernel key for subsequent updates and destroy events.
        // Only a direct socket can reverse, so NAT fields remain unchanged.
        let tuple = if orientation == direction {
            flow.original
        } else {
            flow.reply
        };
        let src = tuple.source;
        let dst = tuple.destination;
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
            let corrected =
                old.direction != direction || old.direction_unknown.unwrap_or(false) != unknown;
            if old.kernel_state == state && old.status == status && !corrected {
                if old.direction_unknown.is_none()
                    || (old.socket_key.is_none() && socket_key.is_some())
                {
                    sqlx::query("UPDATE connection SET direction_unknown=?, socket_key=coalesce(socket_key, ?) WHERE id=?")
                        .bind(unknown).bind(socket_key).bind(old.id).execute(&mut *db).await?;
                }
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
            let revision = self.advance(now);
            if corrected {
                sqlx::query("UPDATE retention SET direction_revision=?")
                    .bind(revision)
                    .execute(&mut *db)
                    .await?;
            }
            sqlx::query("UPDATE connection SET revision=?,flow=?,kernel_state=?,status=?,outcome=?,expires=?,
                direction=?,direction_unknown=?,socket_key=coalesce(socket_key,?),
                source=?,source_port=?,destination=?,destination_port=? WHERE id=?")
                .bind(revision).bind((!flow.destroy).then_some(key)).bind(state)
                .bind(status).bind(outcome).bind(expires).bind(direction).bind(unknown).bind(socket_key)
                .bind(src.ip().to_string()).bind(src.port()).bind(dst.ip().to_string()).bind(dst.port())
                .bind(old.id).execute(db).await?;
        } else if !flow.destroy {
            let (status, outcome) = flow.classify(None, false);
            let snat =
                (flow.reply.destination != flow.original.source).then_some(flow.reply.destination);
            let dnat =
                (flow.reply.source != flow.original.destination).then_some(flow.reply.source);
            sqlx::query(
                "INSERT INTO connection
                (id,revision,flow,source,source_port,destination,destination_port,translated_source,
                 translated_source_port,translated_destination,translated_destination_port,
                 direction,protocol,status,kernel_state,outcome,expires,direction_unknown,socket_key)
                VALUES (?1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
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
            .bind(unknown)
            .bind(socket_key)
            .execute(db)
            .await?;
        }
        Ok(())
    }

    pub async fn apply(&mut self, db: &SqlitePool, batch: &[Event]) -> Result<(), sqlx::Error> {
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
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
                    if *now >= self.history_start.load(Ordering::Acquire) {
                        self.observe(&mut tx, flow, direction, *now).await?;
                    }
                }
                Event::End => {
                    let now = chrono::Utc::now().timestamp_micros();
                    for (i, id) in std::mem::take(&mut self.missing).into_iter().enumerate() {
                        if i > 0 && i % 256 == 0 {
                            tx.commit().await?;
                            tx = db.begin_with("BEGIN IMMEDIATE").await?;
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
        tx.commit().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::{
        Connections, RETENTION,
        flow::{Interfaces, Tuple},
        open, query,
    };
    use nodeye_agent::protocol::ReadNetworkConnections;

    fn flow(id: u32, tcp: Option<u8>) -> Flow {
        let source = "10.5.0.64:41567".parse().unwrap();
        let destination = "10.5.0.59:60000".parse().unwrap();
        Flow {
            socket: None,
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

    fn relay(id: u32, evidence: Option<(&str, Option<&'static str>)>) -> Flow {
        let mut f = flow(id, Some(3));
        f.original = Tuple {
            source: "198.51.100.5:443".parse().unwrap(),
            destination: "192.0.2.10:60174".parse().unwrap(),
        };
        f.reply = Tuple {
            source: f.original.destination,
            destination: f.original.source,
        };
        f.socket = evidence.map(|(key, direction)| {
            Box::new(crate::connections::sockets::Socket {
                key: key.into(),
                direction,
            })
        });
        f
    }

    #[tokio::test]
    async fn midstream_relay_corrects_endpoints_and_filters_without_changing_status() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(&dir.path().join("history")).await.unwrap();
        let mut writer = Writer::default();
        let now = chrono::Utc::now().timestamp_micros();
        writer
            .apply(&db, &[Event::Observed(relay(1, None), "inbound", now)])
            .await
            .unwrap();
        let page = query::read(&db, recent()).await.unwrap();
        assert!(page.rows[0].direction_unknown);
        assert_eq!(page.rows[0].direction, "inbound"); // legacy wire orientation
        assert_eq!(page.rows[0].status, "established");
        let inbound = ReadNetworkConnections {
            direction: "inbound".into(),
            ..recent()
        };
        assert!(
            query::read(&db, inbound.clone())
                .await
                .unwrap()
                .rows
                .is_empty()
        );
        // A live row from before the upgrade is also reconsidered on the first dump.
        sqlx::query("UPDATE connection SET direction_unknown=NULL")
            .execute(&db)
            .await
            .unwrap();
        let evidence = relay(1, Some(("socket-a", Some("outbound"))));
        writer
            .apply(&db, &[Event::Observed(evidence, "inbound", now + 1)])
            .await
            .unwrap();
        let changed = query::read(
            &db,
            ReadNetworkConnections {
                after: Some(page.revision),
                ..inbound
            },
        )
        .await
        .unwrap();
        assert!(changed.reset && changed.rows.is_empty());
        let outbound = ReadNetworkConnections {
            direction: "outbound".into(),
            search: "443".into(),
            ..recent()
        };
        let page = query::read(&db, outbound.clone()).await.unwrap();
        assert_eq!(page.rows.len(), 1);
        let row = &page.rows[0];
        assert_eq!(row.id, now);
        assert_eq!(row.source, "192.0.2.10");
        assert_eq!((row.source_port, row.destination_port), (60174, 443));
        assert_eq!(row.destination, "198.51.100.5");
        assert!(row.translated_source.is_none() && row.translated_destination.is_none());
        assert!(!row.direction_unknown);
        assert_eq!(row.status, "established");
        let mut end = relay(1, None);
        end.destroy = true;
        writer
            .apply(&db, &[Event::Observed(end, "inbound", now + 2)])
            .await
            .unwrap();
        let page = query::read(&db, outbound).await.unwrap();
        assert_eq!(page.rows[0].status, "closed");
        assert_eq!(page.rows[0].source_port, 60174);
    }

    #[tokio::test]
    async fn handshake_survives_reversed_pickup_only_for_the_same_socket() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(&dir.path().join("history")).await.unwrap();
        let mut writer = Writer::default();
        let now = chrono::Utc::now().timestamp_micros();
        let outgoing = |state| {
            let mut f = relay(1, None);
            f.tcp = Some(state);
            f.assured = state == 3;
            std::mem::swap(&mut f.original, &mut f.reply);
            f
        };
        let mut connected = outgoing(3);
        connected.socket = relay(1, Some(("socket-a", Some("inbound")))).socket;
        writer
            .apply(
                &db,
                &[
                    Event::Observed(outgoing(1), "outbound", now),
                    Event::Observed(connected, "outbound", now + 1),
                    Event::Observed(relay(2, Some(("socket-a", None))), "inbound", now + 2),
                    Event::Observed(relay(3, Some(("socket-b", None))), "inbound", now + 3),
                ],
            )
            .await
            .unwrap();
        let page = query::read(&db, recent()).await.unwrap();
        assert!(page.rows[0].direction_unknown);
        for row in &page.rows[1..] {
            assert!(!row.direction_unknown);
            assert_eq!(row.direction, "outbound");
            assert_eq!(row.destination_port, 443);
        }
    }

    #[tokio::test]
    async fn queued_flows_older_than_the_clear_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(&dir.path().join("history")).await.unwrap();
        let start = Arc::new(AtomicI64::new(0));
        let mut writer = Writer::new(start.clone());
        let at = chrono::Utc::now().timestamp_micros();
        let batch = [event(1, 1, at - 1), event(2, 1, at)];
        start.store(at, Ordering::Release);
        writer.apply(&db, &batch).await.unwrap();
        let page = query::read(&db, recent()).await.unwrap();
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].id, at);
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
            ("000", 5),
            ("80", 5),
            ("172", 5),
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
    async fn grouped_pages_count_before_paging_and_keep_details_accessible() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(&dir.path().join("history")).await.unwrap();
        let mut writer = Writer::default();
        let now = chrono::Utc::now().timestamp_micros();
        let mut batch = (1..=41).map(|id| event(id, 1, now)).collect::<Vec<_>>();
        for id in 42..=61 {
            let mut flow = flow(id, Some(1));
            flow.original.destination.set_port(60000 + id as u16);
            batch.push(Event::Observed(flow, "inbound", now));
        }
        writer.apply(&db, &batch).await.unwrap();
        let request = ReadNetworkConnections {
            grouped: true,
            limit: Some(20),
            ..recent()
        };
        let first = query::read(&db, request.clone()).await.unwrap();
        assert_eq!(first.rows.len(), 20);
        assert!(first.more);
        let last = query::read(
            &db,
            ReadNetworkConnections {
                before: Some(first.rows.last().unwrap().revision),
                ..request.clone()
            },
        )
        .await
        .unwrap();
        assert!(!last.more);
        assert_eq!(last.rows.len(), 1);
        let group = &last.rows[0];
        assert_eq!(group.group_count, Some(41));
        assert_eq!(group.revision, now + 40);
        let mut details = ReadNetworkConnections {
            grouped: false,
            group_revision: Some(group.revision),
            ..request
        };
        for count in [20, 20, 1] {
            let page = query::read(&db, details.clone()).await.unwrap();
            assert_eq!(page.rows.len(), count);
            assert_eq!(page.more, count == 20);
            assert!(page.rows.iter().all(|row| row.destination_port == 60000));
            details.before = Some(page.rows.last().unwrap().revision);
        }
        let legacy = query::read(&db, recent()).await.unwrap();
        assert_eq!(legacy.rows.len(), 40);
        assert!(legacy.rows.iter().all(|row| row.group_count.is_none()));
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
        let connections = Connections {
            pool: Some(db.clone()),
            ..Default::default()
        };
        assert_eq!(connections.prune_batch(now).await.unwrap(), 1);
        let retained =
            || sqlx::query_scalar::<_, i64>("SELECT retained FROM retention").fetch_one(&db);
        assert_eq!(retained().await.unwrap(), 3);
        assert_eq!(query::read(&db, recent()).await.unwrap().rows.len(), 1);
        let hour = ReadNetworkConnections {
            seconds: 3600,
            ..recent()
        };
        assert_eq!(query::read(&db, hour).await.unwrap().rows.len(), 2);
        assert_eq!(connections.prune_to_limit(now, 1).await.unwrap(), 2);
        assert_eq!(retained().await.unwrap(), 1);
        assert_eq!(query::read(&db, recent()).await.unwrap().rows[0].id, now);
    }
}
