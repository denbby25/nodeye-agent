use nodeye_agent::protocol::ServerEvents;
use std::{path::Path, time::Duration};
use tokio::{fs, process::Command};

// Only cache the SSH settings, never log rows or event counters. A busy
// dashboard should not start a new sshd process on each event batch.
#[derive(Default)]
pub(super) struct SshCache(tokio::sync::Mutex<Option<(tokio::time::Instant, ServerEvents)>>);

impl SshCache {
    pub(super) async fn settings(&self, root: &Path) -> ServerEvents {
        let mut cached = self.0.lock().await;
        if let Some((time, settings)) = cached.as_ref()
            && time.elapsed() < Duration::from_secs(60)
        {
            return settings.clone();
        }
        let mut settings = ServerEvents::default();
        ssh(root, &mut settings).await;
        *cached = Some((tokio::time::Instant::now(), settings.clone()));
        settings
    }
}

// Never execute host binaries through a container mount. In Docker only report
// explicit global directives, including the standard snippet directory.
async fn ssh(root: &Path, page: &mut ServerEvents) {
    if root == Path::new("/")
        && let Ok(Ok(output)) = tokio::time::timeout(
            Duration::from_secs(2),
            Command::new("/usr/sbin/sshd")
                .arg("-T")
                .kill_on_drop(true)
                .output(),
        )
        .await
        && output.status.success()
    {
        apply(&String::from_utf8_lossy(&output.stdout), page);
        return;
    }
    if let Ok(Some(config)) =
        tokio::time::timeout(Duration::from_secs(1), global_config(root)).await
    {
        apply(&config, page);
    }
}

async fn read(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).await.ok()?;
    if !meta.is_file() || meta.len() > 128 * 1024 {
        return None;
    }
    fs::read_to_string(path).await.ok()
}

async fn global_config(root: &Path) -> Option<String> {
    let dir = root.join("etc/ssh");
    let main = read(&dir.join("sshd_config")).await?;
    let mut result = String::new();
    for line in main.lines() {
        let mut words = line.split_whitespace();
        if words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("include"))
        {
            if words.next()? != "/etc/ssh/sshd_config.d/*.conf" {
                return None;
            }
            let snippets = dir.join("sshd_config.d");
            if !fs::try_exists(&snippets).await.ok()? {
                continue;
            }
            let mut files = fs::read_dir(snippets).await.ok()?;
            let mut paths = vec![];
            while let Some(file) = files.next_entry().await.ok()? {
                if file.path().extension().is_some_and(|ext| ext == "conf") {
                    paths.push(file.path());
                }
                if paths.len() > 64 {
                    return None;
                }
            }
            paths.sort();
            for path in paths {
                result.push_str(&read(&path).await?);
                result.push('\n');
            }
        } else {
            result.push_str(line);
            result.push('\n');
        }
        if result.len() > 256 * 1024 {
            return None;
        }
    }
    Some(result)
}

fn apply(config: &str, page: &mut ServerEvents) {
    for line in config.lines() {
        let mut words = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split([' ', '\t', '='])
            .filter(|w| !w.is_empty());
        let (Some(key), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        let (slot, expected) = match key.to_ascii_lowercase().as_str() {
            "include" | "match" => break,
            "passwordauthentication" => (&mut page.passwords_disabled, "no"),
            "permitrootlogin" => (&mut page.root_disabled, "no"),
            "pubkeyauthentication" => (&mut page.keys_enabled, "yes"),
            "permitemptypasswords" => (&mut page.empty_passwords_disabled, "no"),
            _ => continue,
        };
        slot.get_or_insert(value.eq_ignore_ascii_case(expected));
    }
}
