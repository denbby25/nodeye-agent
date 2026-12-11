use std::{
    io,
    path::{Path, PathBuf},
};

use nodeye_agent::protocol::UptimeResult;
use prost::Message;
use tokio::{fs, io::AsyncWriteExt};

#[derive(Message)]
pub(crate) struct PendingReports {
    #[prost(string, tag = "1")]
    pub(super) enrollment: String,
    #[prost(message, repeated, tag = "2")]
    pub(super) results: Vec<UptimeResult>,
}

impl PendingReports {
    pub(crate) async fn load(database: &Path, enrollment: &str) -> io::Result<Self> {
        match fs::read(checkpoint_path(database)).await {
            Ok(bytes) => {
                let pending = Self::decode(bytes.as_slice())?;
                Ok(if pending.enrollment == enrollment {
                    pending
                } else {
                    Self::default()
                })
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn save(&self, database: &Path) -> io::Result<()> {
        let path = checkpoint_path(database);
        if self.results.is_empty() {
            return match fs::remove_file(path).await {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            };
        }
        let temporary = path.with_extension("uptime-reports.tmp");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)
            .await?;
        file.write_all(&self.encode_to_vec()).await?;
        file.sync_all().await?;
        fs::rename(temporary, path).await
    }
}

fn checkpoint_path(database: &Path) -> PathBuf {
    let mut path = database.as_os_str().to_owned();
    path.push(".uptime-reports");
    path.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn graceful_shutdown_retains_unacknowledged_reports_for_the_same_enrollment() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("agent.sqlite3");
        let report = UptimeResult {
            sequence: 42,
            id: "monitor".into(),
            observed_millis: 123,
            ..Default::default()
        };
        PendingReports {
            enrollment: "current".into(),
            results: vec![report.clone()],
        }
        .save(&database)
        .await
        .unwrap();
        assert_eq!(
            PendingReports::load(&database, "current")
                .await
                .unwrap()
                .results,
            vec![report]
        );
        assert!(
            PendingReports::load(&database, "other")
                .await
                .unwrap()
                .results
                .is_empty()
        );
        PendingReports::default().save(&database).await.unwrap();
        assert!(
            PendingReports::load(&database, "current")
                .await
                .unwrap()
                .results
                .is_empty()
        );
    }
}
