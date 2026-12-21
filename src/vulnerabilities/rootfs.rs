use std::{
    ffi::OsString,
    fs,
    io::{self, Read},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

use bollard::{API_DEFAULT_VERSION, Docker};
use futures_util::StreamExt;
use tempfile::TempDir;
use tokio::{
    io::{AsyncWriteExt, duplex},
    process::ChildStdout,
    time::{Instant, timeout_at},
};
use tokio_util::io::SyncIoBridge;

use super::{COMMAND_TIMEOUT, Scanner, Trace, Uuid, scan_flags, trivy};

impl Scanner {
    pub(super) async fn run_container<T>(
        &self,
        request: Uuid,
        deadline: Instant,
        container: &str,
        format: &[&str],
        read: impl for<'a> AsyncFnOnce(ChildStdout, Trace<'a>) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        if container.len() != 64 || !container.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("Docker did not supply a valid container ID.");
        }
        if deadline <= Instant::now() {
            return Err("Scan time limit reached. Scan again to retry.");
        }
        let phase = format!("Docker container filesystem {container}");
        let trace = Trace {
            request: Some(request),
            phase: &phase,
        };
        log::info!("{trace}: exporting container for fallback scan");
        let root = timeout_at(
            deadline.min(Instant::now() + COMMAND_TIMEOUT),
            self.export_rootfs(container),
        )
        .await
        .unwrap_or(Err("Container filesystem export timed out."))
        .inspect_err(|error| log::warn!("{trace}: {error}"))?;

        let mut args: Vec<OsString> = ["rootfs", "--pkg-types", "os,library"]
            .into_iter()
            .chain(format.iter().copied())
            .map(OsString::from)
            .collect();
        args.extend(scan_flags());
        args.push(root.path().into());
        let result = self
            .run(
                Some(request),
                &phase,
                deadline,
                args.iter().map(OsString::as_os_str),
                read,
            )
            .await
            .map(|output: trivy::CommandOutput<T>| output.value);
        // Removing a large exported filesystem can take time.
        if let Ok(Err(error)) = tokio::task::spawn_blocking(move || root.close()).await {
            log::warn!(
                "{trace}: could not remove container filesystem: {}",
                error.kind()
            );
        }
        result
    }

    async fn export_rootfs(&self, container: &str) -> Result<TempDir, &'static str> {
        let client = Docker::connect_with_unix(
            &self.socket.to_string_lossy(),
            COMMAND_TIMEOUT.as_secs(),
            API_DEFAULT_VERSION,
        )
        .map_err(|_| "Could not connect to Docker for the container filesystem.")?
        .negotiate_version()
        .await
        .map_err(|_| "Could not connect to Docker for the container filesystem.")?;

        // Backpressure keeps the Docker export and extraction bounded in memory.
        // Closing the writer on cancellation also releases the blocking extractor.
        let (reader, mut writer) = duplex(64 * 1024);
        let reader = SyncIoBridge::new(reader);
        let extraction = tokio::task::spawn_blocking(move || extract_rootfs(reader));
        let mut export = client.export_container(container);
        while let Some(chunk) = export.next().await {
            let chunk = chunk.map_err(|_| "Could not export the Docker container filesystem.")?;
            writer
                .write_all(&chunk)
                .await
                .map_err(|_| "Could not extract the Docker container filesystem.")?;
        }
        drop(writer);
        extraction
            .await
            .map_err(|_| "Could not finish extracting the Docker container filesystem.")?
            .map_err(|error| {
                log::warn!(
                    "Docker container filesystem extraction failed: {}",
                    error.kind()
                );
                "Could not extract the Docker container filesystem."
            })
    }
}

fn extract_rootfs(reader: impl Read) -> io::Result<TempDir> {
    let root = tempfile::tempdir()?;
    let path = root.path().canonicalize()?;
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_mtime(false);
    archive.set_mask(0o077);
    let mut has_entries = false;
    for entry in archive.entries()? {
        let mut entry = entry?;
        has_entries = true;
        let kind = entry.header().entry_type();
        // Regular files and links are enough for package detection. Parent directories
        // are created by unpack_in; devices and other special files are never created.
        if (kind.is_file() || kind.is_gnu_sparse() || kind.is_hard_link() || kind.is_symlink())
            && !entry.unpack_in(&path)?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsafe export path",
            ));
        }
    }
    if !has_entries {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Empty container export",
        ));
    }
    // Drain the tar padding as Docker may still be streaming it.
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    contain_links(&path, &path, true)?;
    contain_links(&path, &path, false)?;
    Ok(root)
}

fn contain_links(root: &Path, directory: &Path, rewrite_absolute: bool) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            contain_links(root, &path, rewrite_absolute)?;
        } else if kind.is_symlink() {
            if rewrite_absolute {
                let target = fs::read_link(&path)?;
                if let Ok(target) = target.strip_prefix("/") {
                    let mut relative = PathBuf::from(".");
                    for _ in directory
                        .strip_prefix(root)
                        .expect("directory is inside root")
                        .components()
                    {
                        relative.push("..");
                    }
                    fs::remove_file(&path)?;
                    symlink(relative.join(target), &path)?;
                }
            } else if !path
                .canonicalize()
                .is_ok_and(|target| target.starts_with(root))
            {
                // Never let Trivy resolve a link into the agent or host filesystem.
                fs::remove_file(&path)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, extract::Request, response::Response};
    use tar::{Builder, EntryType, Header};
    use tokio::{
        net::UnixListener,
        sync::{Mutex, watch},
    };

    #[test]
    fn extracts_packages_and_keeps_links_inside_the_container_root() {
        let mut export = Builder::new(Vec::new());
        let release = b"ID=alpine\nVERSION_ID=3.25\n";
        let mut file = Header::new_gnu();
        file.set_mode(0o644);
        file.set_size(release.len() as u64);
        export
            .append_data(&mut file, "usr/lib/os-release", &release[..])
            .unwrap();

        let mut link = Header::new_gnu();
        link.set_entry_type(EntryType::Symlink);
        link.set_mode(0o777);
        link.set_size(0);
        export
            .append_link(&mut link, "etc/os-release", "/usr/lib/os-release")
            .unwrap();
        export
            .append_link(&mut link, "escape", "../../etc/passwd")
            .unwrap();

        let mut special = Header::new_gnu();
        special.set_entry_type(EntryType::Fifo);
        special.set_mode(0o600);
        special.set_size(0);
        export
            .append_data(&mut special, "pipe", io::empty())
            .unwrap();

        let archive = export.into_inner().unwrap();
        let root = extract_rootfs(archive.as_slice()).unwrap();
        assert_eq!(
            fs::read(root.path().join("etc/os-release")).unwrap(),
            release
        );
        assert!(fs::symlink_metadata(root.path().join("escape")).is_err());
        assert!(fs::symlink_metadata(root.path().join("pipe")).is_err());
        assert!(extract_rootfs(io::empty()).is_err());
    }

    #[tokio::test]
    async fn streams_container_export_from_docker() {
        let mut archive = Builder::new(Vec::new());
        let data = b"runtime package data";
        let mut header = Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(data.len() as u64);
        archive
            .append_data(&mut header, "var/lib/packages", &data[..])
            .unwrap();
        let archive = archive.into_inner().unwrap();
        let container = "a".repeat(64);
        let endpoint = format!("/containers/{container}/export");
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let app = Router::new().fallback(move |request: Request| {
            let archive = archive.clone();
            let endpoint = endpoint.clone();
            async move {
                let path = request.uri().path();
                if path.ends_with("/version") {
                    Response::new(Body::from(r#"{"ApiVersion":"1.51"}"#))
                } else if path.ends_with(&endpoint) {
                    Response::new(Body::from(archive))
                } else {
                    Response::builder().status(404).body(Body::empty()).unwrap()
                }
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let scanner = Scanner {
            cache: directory.path().join("cache"),
            socket,
            root: directory.path().to_path_buf(),
            last_db_check: Mutex::new(None),
            monitoring: watch::channel(false).0,
        };
        let root = scanner.export_rootfs(&container).await.unwrap();
        assert_eq!(
            fs::read(root.path().join("var/lib/packages")).unwrap(),
            data
        );
        assert!(scanner.export_rootfs(&"b".repeat(64)).await.is_err());
        server.abort();
    }
}
