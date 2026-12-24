mod collect;
mod parse;
mod retention;
mod review;

use crate::{config::Config, repository::history_files};
use nodeye_agent::protocol::{LoginNotice, ReadServerEvents, ServerEvent, ServerEvents};
use nodeye_monitoring::activity::SERVER_EVENT_LIMIT;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{mpsc, watch};

type Error = Box<dyn std::error::Error + Send + Sync>;
fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[derive(Clone)]
pub(crate) struct Events {
    pub(crate) db: SqlitePool,
    pub(crate) history_path: PathBuf,
    root: PathBuf,
    zone: chrono_tz::Tz,
    days: u32,
    collecting: Arc<AtomicBool>,
    files: Arc<AtomicBool>,
    revision: Arc<AtomicI64>,
    history_start: Arc<AtomicI64>,
    ssh: Arc<review::SshCache>,
    pending: watch::Receiver<Option<LoginNotice>>,
    ack: mpsc::Sender<String>,
}

async fn open(path: &Path, base: &Path) -> Result<SqlitePool, Error> {
    let cursor_path = history_files::sibling(base, ".cursors.sqlite3");
    let cursors =
        history_files::open_state(&cursor_path, sqlx::migrate!("./cursor-migrations")).await?;
    cursors.close().await;
    // Logs can include account names and addresses. SQLite inherits the
    // permissions of this file for its WAL and shared memory files.
    tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)
        .await?;
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(2));
    let db = SqlitePoolOptions::new()
        .max_connections(3)
        .after_connect(move |db, _| {
            let path = cursor_path.clone();
            Box::pin(async move {
                sqlx::query("ATTACH DATABASE ? AS cursors")
                    .bind(path.to_string_lossy().into_owned())
                    .execute(db)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await?;
    sqlx::migrate!("./event-migrations").run(&db).await?;
    Ok(db)
}

#[cfg(test)]
pub(crate) async fn fixture(root: &std::path::Path) -> Result<Events, Error> {
    Ok(Events {
        history_path: root.join("events.sqlite"),
        db: open(&root.join("events.sqlite"), &root.join("events.sqlite")).await?,
        root: root.to_owned(),
        zone: chrono_tz::Tz::UTC,
        days: 30,
        collecting: Default::default(),
        files: Default::default(),
        revision: Default::default(),
        history_start: Default::default(),
        ssh: Default::default(),
        pending: tokio::sync::watch::channel(None).1,
        ack: tokio::sync::mpsc::channel(1).0,
    })
}

impl Events {
    pub async fn start(
        config: &Config,
        enrollment: &str,
        journal: &SqlitePool,
    ) -> Result<Self, Error> {
        let mut path = config.database_path.as_os_str().to_owned();
        path.push(format!(".{enrollment}.events.sqlite3"));
        let history_path = PathBuf::from(path);
        let current = history_files::current_path(journal, &history_path).await?;
        let db = open(&current, &history_path).await?;
        let (sender, pending) = watch::channel(None);
        let (ack, receiver) = mpsc::channel(4);
        let root = config.host_root.clone().unwrap_or_else(|| "/".into());
        let events = Self {
            db,
            history_path,
            zone: collect::host_zone(&root).await,
            root,
            days: config.event_retention_days,
            collecting: Arc::default(),
            files: Arc::default(),
            revision: Arc::new(AtomicI64::new(now())),
            history_start: Arc::default(),
            ssh: Arc::default(),
            pending,
            ack,
        };
        let worker = events.clone();
        tokio::spawn(async move {
            tokio::join!(worker.collect(), worker.run(sender, receiver));
        });
        log::info!("Started server event collection");
        Ok(events)
    }

    fn collecting(&self) -> bool {
        self.collecting.load(Ordering::Relaxed) || self.files.load(Ordering::Relaxed)
    }

    pub(crate) fn start_history_at(&self, millis: i64) {
        self.history_start.store(millis, Ordering::Release);
    }

    pub(crate) fn history_cleared(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
    }

    // Include source availability so restarting a quiet log source refreshes the page.
    pub fn revision(&self) -> i64 {
        (self.revision.load(Ordering::Relaxed) << 1) | i64::from(self.collecting())
    }

    pub fn pending(&self) -> Option<LoginNotice> {
        self.pending.borrow().clone()
    }
    pub fn acknowledge(&self, id: String) {
        if self.pending.borrow().as_ref().is_some_and(|n| n.id == id) {
            let _ = self.ack.try_send(id);
        }
    }

    fn cutoff(&self) -> i64 {
        now() - i64::from(self.days) * 86_400_000
    }

    async fn run(
        &self,
        sender: watch::Sender<Option<LoginNotice>>,
        mut receiver: mpsc::Receiver<String>,
    ) {
        let mut notices = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                ack = receiver.recv() => {
                    let Some(id) = ack else { break };
                    let result = sqlx::query("UPDATE event SET pending=NULL WHERE pending=?")
                        .bind(id).execute(&self.db).await;
                    if let Err(error) = result {
                        log::warn!("Cannot acknowledge login: {error}");
                    } else {
                        notices.reset_immediately();
                    }
                }
                _ = notices.tick() => {
                    match self.next_notice().await {
                        Ok(row) => { sender.send_replace(row); }
                        Err(error) => log::warn!("Cannot read pending login: {error}"),
                    }
                }
            }
        }
    }

    async fn next_notice(&self) -> Result<Option<LoginNotice>, sqlx::Error> {
        let row = sqlx::query_as::<_, (String, String, String, i64)>(
            "SELECT pending,login_user,ip,observed FROM event
             WHERE pending IS NOT NULL AND observed>=? ORDER BY id LIMIT 1",
        )
        .bind(self.cutoff())
        .fetch_optional(&self.db)
        .await?;
        Ok(row.map(|(id, user, ip, observed_at_millis)| LoginNotice {
            id,
            user,
            ip,
            observed_at_millis,
        }))
    }

    async fn position(&self, source: &str) -> Result<Option<String>, sqlx::Error> {
        sqlx::query_scalar("SELECT cursor FROM cursors.position WHERE source=?")
            .bind(source)
            .fetch_optional(&self.db)
            .await
    }

    // Commit the position only when all the records preceding it are durable.
    async fn save(
        &self,
        source: &str,
        cursor: &str,
        entries: Vec<parse::Entry>,
    ) -> Result<(), sqlx::Error> {
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let start = self.history_start.load(Ordering::Acquire);
        let cutoff = self.cutoff().max(start);
        let mut changed = false;
        for entry in entries {
            let e = entry.row;
            if e.observed_at_millis < cutoff {
                continue;
            }
            let bucket = (entry.user.is_none()).then_some(e.observed_at_millis / 60_000);
            let notice = entry
                .user
                .as_ref()
                .map(|_| uuid::Uuid::new_v4().to_string());
            let result = sqlx::query(
                "INSERT INTO event(observed,category,level,service,message,ip,bucket,
                                  fingerprint,source,login_user,pending)
                SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11 WHERE NOT EXISTS (
                  SELECT 1 FROM event WHERE fingerprint=?8 AND source<>?9 AND observed BETWEEN max(?12,?1-2000) AND ?1+2000
                ) ON CONFLICT(bucket,fingerprint,level) WHERE bucket IS NOT NULL
                DO UPDATE SET occurrences=CASE WHEN event.observed<?12 THEN 1 ELSE occurrences+1 END,
                    observed=max(observed,excluded.observed), source=excluded.source
                WHERE event.source=excluded.source OR event.observed<?12",
            )
            .bind(e.observed_at_millis)
            .bind(&e.category)
            .bind(&e.level)
            .bind(&e.service)
            .bind(&e.message)
            .bind(&e.ip)
            .bind(bucket)
            .bind(entry.fingerprint)
            .bind(source)
            .bind(entry.user)
            .bind(notice)
            .bind(start)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() > 0 {
                retention::record(&mut tx, &e).await?;
                changed = true;
            }
        }
        sqlx::query("INSERT OR REPLACE INTO cursors.position VALUES(?,?)")
            .bind(source)
            .bind(cursor)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        if changed {
            self.revision.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    pub async fn read(&self, q: ReadServerEvents) -> Result<ServerEvents, sqlx::Error> {
        let cutoff = self.cutoff();
        let mut query = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            "SELECT id,observed,category,level,service,message,ip,occurrences FROM event WHERE observed>=",
        );
        query.push_bind(cutoff);
        if q.before_id > 0 {
            query
                .push(" AND (observed,id)<(")
                .push_bind(q.before_millis)
                .push(",")
                .push_bind(q.before_id)
                .push(")");
        }
        if !q.category.is_empty() {
            query.push(" AND category=").push_bind(q.category);
        }
        if !q.search.is_empty() {
            query.push(" AND instr(lower(service||' '||message||' '||ip||' '||level||' '||replace(category,'_',' ')),lower(")
                .push_bind(q.search).push("))>0");
        }
        let mut tx = self.db.begin().await?;
        let mut rows: Vec<ServerEvent> = query
            .push(" ORDER BY observed DESC,id DESC LIMIT ")
            .push_bind(SERVER_EVENT_LIMIT as i64 + 1)
            .build_query_as::<(i64, i64, String, String, String, String, String, i64)>()
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(
                |(id, observed_at_millis, category, level, service, message, ip, occurrences)| {
                    ServerEvent {
                        id,
                        observed_at_millis,
                        category,
                        level,
                        service,
                        message,
                        ip,
                        occurrences,
                    }
                },
            )
            .collect();
        let more = rows.len() > SERVER_EVENT_LIMIT;
        rows.truncate(SERVER_EVENT_LIMIT);
        let (failed_logins, blocked_ips, last_login_ip) =
            sqlx::query_as::<_, (i64, i64, Option<String>)>(
                "SELECT failed_logins - (
                SELECT coalesce(sum(attempts),0) FROM failed_login_minute
                WHERE minute<=?1/60000 AND observed<?1
             ), blocked_ips - (
                SELECT count(*) FROM blocked_address WHERE observed<?1
             ), (
                SELECT ip FROM event WHERE category='successful_login' AND observed>=?1
                ORDER BY observed DESC,id DESC LIMIT 1
             ) FROM security_totals",
            )
            .bind(cutoff)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        let page = ServerEvents {
            rows,
            more,
            failed_logins,
            blocked_ips,
            last_login_ip: last_login_ip.unwrap_or_default(),
            retention_days: self.days,
            collecting: self.collecting(),
            ..self.ssh.settings(&self.root).await
        };
        Ok(page)
    }
}
