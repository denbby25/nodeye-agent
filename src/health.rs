use std::{
    env,
    io::{self, Read},
    os::unix::{fs::FileTypeExt, net::UnixStream},
    path::Path,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{fs, io::AsyncWriteExt, net::UnixListener, time};

const SOCKET_ENV: &str = "NODEYE_AGENT_HEALTH_SOCKET";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn check() -> ExitCode {
    if env::var_os(SOCKET_ENV).is_some_and(|path| probe(Path::new(&path)).unwrap_or(false)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn probe(path: &Path) -> io::Result<bool> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(PROBE_TIMEOUT))?;
    let mut state = [0];
    stream.read_exact(&mut state)?;
    Ok(state == [1])
}

pub(crate) async fn serve(connected: Arc<AtomicBool>) {
    let Some(path) = env::var_os(SOCKET_ENV) else {
        return;
    };
    if let Err(error) = listen(Path::new(&path), &connected).await {
        log::warn!("Docker health listener unavailable: {error}");
    }
}

async fn listen(path: &Path, connected: &AtomicBool) -> io::Result<()> {
    // A container restart can leave the previous Unix socket on disk.
    if fs::symlink_metadata(path)
        .await
        .is_ok_and(|metadata| metadata.file_type().is_socket())
    {
        fs::remove_file(path).await?;
    }
    let listener = UnixListener::bind(path)?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let state = [u8::from(connected.load(Ordering::Relaxed))];
        let _ = time::timeout(PROBE_TIMEOUT, stream.write_all(&state)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_follows_connection_state() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("health.sock");
        let connected = Arc::new(AtomicBool::new(false));
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn({
            let path = path.clone();
            let connected = connected.clone();
            async move { listen(&path, &connected).await }
        });
        time::timeout(PROBE_TIMEOUT, async {
            while !path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        for state in [false, true, false, true] {
            connected.store(state, Ordering::Relaxed);
            let path = path.clone();
            assert_eq!(
                tokio::task::spawn_blocking(move || probe(&path)).await??,
                state
            );
        }

        workers.shutdown().await;
        assert!(probe(&path).is_err());
        Ok(())
    }
}
