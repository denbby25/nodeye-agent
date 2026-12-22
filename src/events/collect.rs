use super::{
    Error, Events, now,
    parse::{Entry, entry},
};
use chrono::{DateTime, Datelike, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;
use serde_json::Value;
use std::{
    io::SeekFrom, os::unix::fs::MetadataExt, path::PathBuf, process::Stdio, sync::atomic::Ordering,
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncSeekExt},
    process::Command,
};
use tokio_stream::StreamExt;
use tokio_util::codec::{FramedRead, LinesCodec};

const FILES: &[&str] = &[
    "auth.log",
    "secure",
    "messages",
    "syslog",
    "kern.log",
    "daemon.log",
    "cron",
    "mail.log",
    "maillog",
    "ufw.log",
];
const EXTRA: &[&str] = &[
    "fail2ban.log",
    "audit/audit.log",
    "dpkg.log",
    "apt/history.log",
    "dnf.log",
    "yum.log",
    "pacman.log",
    "zypp/history",
    "apk.log",
    "zypper.log",
];
const CHUNK: u64 = 64 * 1024;

impl Events {
    pub(super) async fn collect(&self) {
        let journal = async {
            loop {
                match self.journal_directory().await {
                    Some(path) => {
                        if let Err(error) = self.follow(path).await {
                            log::warn!("Journal stream stopped: {error}");
                        }
                        self.collecting.store(false, Ordering::Relaxed);
                    }
                    None => self.collecting.store(false, Ordering::Relaxed),
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        };
        let files = async {
            let mut failed = false;
            loop {
                let mut readable = false;
                let mut error = false;
                for name in EXTRA.iter().chain(FILES) {
                    if self.collecting.load(Ordering::Relaxed) && FILES.contains(name) {
                        continue;
                    }
                    match self.tail(name).await {
                        Ok(found) => readable |= found,
                        Err(e) => {
                            if !failed && !error {
                                log::warn!("Cannot read event log {name}: {e}");
                            }
                            error = true;
                        }
                    }
                }
                failed = error;
                self.files.store(readable, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        tokio::join!(journal, files);
    }

    async fn journal_directory(&self) -> Option<PathBuf> {
        let id = fs::read_to_string(self.root.join("etc/machine-id"))
            .await
            .ok()?;
        let id = id.trim();
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        for base in ["var/log/journal", "run/log/journal"] {
            let path = self.root.join(base).join(id);
            if fs::try_exists(path.join("system.journal"))
                .await
                .unwrap_or(false)
            {
                return Some(path);
            }
        }
        None
    }

    async fn follow(&self, path: PathBuf) -> Result<(), Error> {
        let mut command = Command::new("journalctl");
        command.arg("--directory").arg(path).args([
            "--no-pager",
            "--follow",
            "--no-tail",
            "--output=json",
            "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_UID,PRIORITY",
        ]);
        if let Some(cursor) = self.position("journal").await? {
            command.arg("--after-cursor").arg(cursor);
        } else {
            command.arg(format!("--since=@{}", now() / 1000));
        }
        let mut child = command
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stream = FramedRead::new(
            child.stdout.take().expect("piped journal"),
            LinesCodec::new_with_max_length(128 * 1024),
        );
        self.collecting.store(true, Ordering::Relaxed);
        let mut batch = Vec::new();
        let mut cursor = None;
        let mut flush = tokio::time::interval(Duration::from_millis(250));
        loop {
            let done = tokio::select! {
                line = stream.next() => match line {
                    None => true,
                    Some(Err(tokio_util::codec::LinesCodecError::MaxLineLengthExceeded)) => continue,
                    Some(Err(error)) => return Err(error.into()),
                    Some(Ok(line)) => {
                        if let Ok(data) = serde_json::from_str::<Value>(&line)
                            && let Some(position) = data["__CURSOR"].as_str()
                        {
                            cursor = Some(position.to_string());
                            if let Some(record) = journal_entry(&data) {
                                batch.push(record);
                            }
                        }
                        if batch.len() < 128 { continue; }
                        false
                    }
                },
                _ = flush.tick() => false,
            };
            if let Some(position) = cursor.take() {
                self.save("journal", &position, std::mem::take(&mut batch))
                    .await?;
            }
            if done {
                return Err(format!("journalctl exited with {}", child.wait().await?).into());
            }
        }
    }

    async fn tail(&self, name: &str) -> Result<bool, Error> {
        let path = self.root.join("var/log").join(name);
        let meta = match fs::symlink_metadata(&path).await {
            Ok(m) if m.is_file() => m,
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let key = format!("{}:{}", meta.dev(), meta.ino());
        let position = self.position(name).await?;
        let Some(saved) = position else {
            self.save(name, &format!("{key}:{}", meta.len()), vec![])
                .await?;
            return Ok(true);
        };
        let mut offset = saved
            .rsplit_once(':')
            .filter(|(id, _)| *id == key)
            .and_then(|(_, n)| n.parse::<u64>().ok())
            .filter(|n| *n <= meta.len())
            .unwrap_or(0);
        if offset == meta.len() && saved == format!("{key}:{offset}") {
            return Ok(true);
        }
        let mut file = fs::File::open(path).await?;
        if file.metadata().await?.ino() != meta.ino() {
            return Ok(false);
        }
        file.seek(SeekFrom::Start(offset)).await?;
        let mut buf = Vec::new();
        file.take(CHUNK).read_to_end(&mut buf).await?;
        // Wait for a complete line across short writes. Skip oversized records.
        let len = buf.iter().rposition(|b| *b == b'\n').map_or(
            if buf.len() == CHUNK as usize {
                buf.len()
            } else {
                0
            },
            |i| i + 1,
        );
        let mut batch = Vec::new();
        for line in buf[..len].split_inclusive(|b| *b == b'\n').take(256) {
            offset += line.len() as u64;
            let line = String::from_utf8_lossy(line);
            if !line.trim().is_empty() {
                batch.push(file_entry(name, line.trim(), self.zone));
            }
        }
        self.save(name, &format!("{key}:{offset}"), batch).await?;
        Ok(true)
    }
}

fn journal_entry(data: &Value) -> Option<Entry> {
    let at = data["__REALTIME_TIMESTAMP"].as_str()?.parse::<i64>().ok()? / 1000;
    let comm = data["_COMM"].as_str();
    let service = data["SYSLOG_IDENTIFIER"]
        .as_str()
        .or(comm)
        .unwrap_or("system");
    let trusted = data["_UID"] == "0"
        && comm
            .is_some_and(|c| c == service || c.starts_with("sshd") && service.starts_with("sshd"));
    Some(entry(
        at,
        service,
        data["MESSAGE"].as_str()?,
        data["PRIORITY"].as_str().and_then(|s| s.parse().ok()),
        trusted,
    ))
}

// Traditional syslog timestamps contain neither an offset nor a year.
pub(super) async fn host_zone(root: &std::path::Path) -> Tz {
    if let Ok(path) = fs::read_link(root.join("etc/localtime")).await
        && let Some((_, zone)) = path.to_string_lossy().split_once("zoneinfo/")
        && let Ok(zone) = zone.parse()
    {
        return zone;
    }
    fs::read_to_string(root.join("etc/timezone"))
        .await
        .ok()
        .and_then(|name| name.trim().parse().ok())
        .unwrap_or(Tz::UTC)
}

fn file_entry(name: &str, line: &str, zone: Tz) -> Entry {
    let current = Utc::now().with_timezone(&zone);
    let mut at = current.timestamp_millis();
    let mut rest = line;
    if let Some((time, body)) = line.split_once(' ')
        && let Ok(time) = DateTime::parse_from_rfc3339(time)
    {
        at = time.timestamp_millis();
        rest = body;
    } else if let Some(prefix) = line.get(..15)
        && let Ok(date) = NaiveDateTime::parse_from_str(
            &format!("{} {prefix}", current.year()),
            "%Y %b %e %H:%M:%S",
        )
    {
        let date = if date.month() == 12 && current.month() == 1 {
            date.with_year(current.year() - 1).unwrap_or(date)
        } else {
            date
        };
        if let Some(local) = zone.from_local_datetime(&date).latest() {
            at = local.timestamp_millis();
        }
        rest = line[15..].trim_start();
    } else if let Some(date) = line.get(..19)
        && let Ok(date) = NaiveDateTime::parse_from_str(date, "%Y-%m-%d %H:%M:%S")
        && let Some(local) = zone.from_local_datetime(&date).latest()
    {
        at = local.timestamp_millis();
    }
    if FILES.contains(&name)
        && let Some((header, message)) = rest.split_once(": ")
    {
        let service = header.split_whitespace().next_back().unwrap_or(name);
        return entry(at, service, message, None, true);
    }
    entry(at, name, line, None, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodeye_agent::protocol::ReadServerEvents;
    use tokio::io::AsyncWriteExt;

    async fn fixture(root: &std::path::Path) -> Result<Events, Error> {
        Ok(Events {
            db: super::super::open(&root.join("events.sqlite")).await?,
            root: root.to_owned(),
            zone: Tz::UTC,
            days: 30,
            collecting: Default::default(),
            files: Default::default(),
            revision: Default::default(),
            ssh: Default::default(),
            pending: tokio::sync::watch::channel(None).1,
            ack: tokio::sync::mpsc::channel(1).0,
        })
    }

    #[test]
    fn host_time_and_authentication_evidence() {
        let sample = file_entry(
            "secure",
            "Jul  2 10:24:00 server sshd[34]: Accepted password for admin from 192.0.2.1 port 6678 ssh2",
            chrono_tz::Asia::Manila,
        );
        let at = DateTime::from_timestamp_millis(sample.row.observed_at_millis).unwrap();
        assert_eq!(at.format("%m-%d %H:%M").to_string(), "07-02 02:24");
        assert_eq!(sample.user.as_deref(), Some("admin"));
        for (name, message) in [
            (
                "CRON",
                "pam_unix(cron:session): session opened for user root",
            ),
            (
                "sshd",
                "pam_unix(sshd:auth): authentication failure; rhost=192.0.2.1",
            ),
            (
                "sudo",
                "pam_unix(sudo:session): session opened for user root",
            ),
            ("systemd-logind", "New session 420 of user root."),
        ] {
            let record = entry(now(), name, message, None, true);
            assert!(record.user.is_none());
            assert_ne!(record.row.category, "failed_login");
        }
        let untrusted = entry(
            now(),
            "sshd",
            "Accepted password for admin from 192.0.2.1",
            None,
            false,
        );
        assert!(untrusted.user.is_none());
        let record = entry(
            now(),
            "sudo",
            "COMMAND=/bin/script --password confidential",
            None,
            true,
        );
        assert!(!record.row.message.contains("confidential"));
    }

    #[tokio::test]
    async fn revision_tracks_rows_and_counts_but_not_cursor_only_changes() -> Result<(), Error> {
        let temp = tempfile::tempdir()?;
        let events = fixture(temp.path()).await?;
        let initial = events.revision();
        events.save("journal", "start", vec![]).await?;
        assert_eq!(initial, events.revision());
        let time = now();
        let attempt = || {
            entry(
                time,
                "sshd",
                "Failed password for root from 192.0.2.1",
                None,
                true,
            )
        };
        events.save("journal", "first", vec![attempt()]).await?;
        let first = events.revision();
        assert_ne!(initial, first);
        events
            .save("auth.log", "duplicate", vec![attempt()])
            .await?;
        assert_eq!(first, events.revision());
        events.save("journal", "second", vec![attempt()]).await?;
        let second = events.revision();
        assert_ne!(first, second);
        let page = events.read(Default::default()).await?;
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.failed_logins, 2);
        events.files.store(true, Ordering::Relaxed);
        assert_ne!(second, events.revision());
        let before = events.revision();
        sqlx::query("UPDATE event SET observed=1")
            .execute(&events.db)
            .await?;
        events.prune().await?;
        assert_ne!(before, events.revision());
        Ok(())
    }

    #[tokio::test]
    async fn resumes_sources_aggregates_failures_and_queues_only_logins() -> Result<(), Error> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let logs = root.join("var/log");
        fs::create_dir_all(&logs).await?;
        let path = logs.join("auth.log");
        fs::write(&path, "old line\n").await?;
        let events = fixture(root).await?;
        events.tail("auth.log").await?;
        let at = now() / 60000 * 60000;
        let login = "Accepted publickey for ana from 2001:db8::1 port 23 ssh2";
        let data = serde_json::json!({"__REALTIME_TIMESTAMP":(at*1000).to_string(),
            "SYSLOG_IDENTIFIER":"sshd","_UID":"0","_COMM":"sshd-session","MESSAGE":login});
        events
            .save("journal", "cursor", vec![journal_entry(&data).unwrap()])
            .await?;
        events.db.close().await;
        let events = fixture(root).await?;
        assert_eq!(events.position("journal").await?.as_deref(), Some("cursor"));
        let stamp = DateTime::from_timestamp_millis(at).unwrap().to_rfc3339();
        let mut file = fs::OpenOptions::new().append(true).open(&path).await?;
        for msg in [
            format!("sshd[7]: {login}"),
            "sshd: Failed password for root from 192.0.2.3 port 123".into(),
            "sshd: Failed password for root from 192.0.2.3 port 456".into(),
            "CRON: pam_unix(cron:session): session opened for user root".into(),
            "kernel: [UFW BLOCK] IN=eth0 SRC=192.0.2.3".into(),
        ] {
            file.write_all(format!("{stamp} host {msg}\n").as_bytes())
                .await?;
        }
        file.flush().await?;
        events.tail("auth.log").await?;
        events.tail("auth.log").await?;
        let page = events.read(Default::default()).await?;
        assert_eq!(page.rows.len(), 4);
        assert_eq!(page.failed_logins, 2);
        assert_eq!(page.last_login_ip, "2001:db8::1");
        assert_eq!(page.blocked_ips, 1);
        let page = events
            .read(ReadServerEvents {
                category: "failed_login".into(),
                search: "ROOT".into(),
                ..Default::default()
            })
            .await?;
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].occurrences, 2);
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "SELECT login_user FROM event WHERE pending IS NOT NULL"
            )
            .fetch_all(&events.db)
            .await?,
            ["ana"]
        );
        fs::rename(&path, logs.join("auth.log.1")).await?;
        fs::write(
            &path,
            "host login: pam_unix(login:session): session opened for user ana(uid=1000) by LOGIN\n",
        )
        .await?;
        events.tail("auth.log").await?;
        let page = events.read(Default::default()).await?;
        assert_eq!(page.rows[0].category, "successful_login");
        assert_eq!(page.last_login_ip, "");
        sqlx::query("UPDATE event SET observed=1")
            .execute(&events.db)
            .await?;
        events.prune().await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM event")
                .fetch_one(&events.db)
                .await?,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn pages_tied_timestamps_and_reviews_global_ssh_settings() -> Result<(), Error> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).await?;
        fs::write(
            root.join("etc/ssh/sshd_config.d/01.conf"),
            "PasswordAuthentication no\n",
        )
        .await?;
        fs::write(root.join("etc/ssh/sshd_config"),"Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin prohibit-password\nPubkeyAuthentication yes\nMatch User test\nPermitEmptyPasswords yes").await?;
        let events = fixture(root).await?;
        let at = now();
        events
            .save(
                "journal",
                "end",
                (0..41)
                    .map(|i| entry(at, "kernel", &format!("message {i}"), Some(4), true))
                    .collect(),
            )
            .await?;
        let page = events.read(Default::default()).await?;
        assert!(page.more);
        assert_eq!(page.passwords_disabled, Some(true));
        assert_eq!(page.root_disabled, Some(false));
        assert_eq!(page.keys_enabled, Some(true));
        assert_eq!(page.empty_passwords_disabled, None);
        let last = page.rows.last().unwrap();
        let page = events
            .read(ReadServerEvents {
                before_millis: at,
                before_id: last.id,
                ..Default::default()
            })
            .await?;
        assert!(!page.more);
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].level, "warning");
        Ok(())
    }
}
