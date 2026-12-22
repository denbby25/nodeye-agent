use nodeye_agent::protocol::ServerEvents;
use std::{io::ErrorKind, os::unix::fs::MetadataExt, path::Path, time::Duration};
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
    let _ = tokio::time::timeout(Duration::from_secs(1), file_checks(root, page)).await;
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

async fn file_checks(root: &Path, page: &mut ServerEvents) {
    let dir = root.join("etc/ssh");
    let Ok(meta) = fs::symlink_metadata(&dir).await else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    page.ssh_hardening.insert(
        "directory_protected".into(),
        meta.uid() == 0 && meta.mode() & 0o022 == 0,
    );
    if let Ok(meta) = fs::symlink_metadata(dir.join("sshd_config")).await
        && meta.is_file()
    {
        page.ssh_hardening.insert(
            "config_protected".into(),
            meta.uid() == 0 && meta.mode() & 0o022 == 0,
        );
    }

    let mut found = false;
    let mut protected = true;
    for name in [
        "ssh_host_rsa_key",
        "ssh_host_ecdsa_key",
        "ssh_host_ed25519_key",
        "ssh_host_dsa_key",
        "ssh_host_xmss_key",
    ] {
        match fs::symlink_metadata(dir.join(name)).await {
            Ok(meta) if meta.is_file() => {
                found = true;
                protected &= meta.uid() == 0 && meta.mode() & 0o077 == 0;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            _ => return,
        }
    }
    if found {
        page.ssh_hardening
            .insert("host_keys_protected".into(), protected);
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
    if !fs::symlink_metadata(&dir).await.ok()?.is_dir() {
        return None;
    }
    let main = read(&dir.join("sshd_config")).await?;
    let mut result = String::new();
    for line in global_lines(&main) {
        let mut tokens = words(line);
        if tokens
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("include"))
        {
            if !matches!(
                tokens.next()?.trim_matches('"'),
                "/etc/ssh/sshd_config.d/*.conf" | "sshd_config.d/*.conf"
            ) || tokens.next().is_some()
            {
                return None;
            }
            let snippets = dir.join("sshd_config.d");
            match fs::symlink_metadata(&snippets).await {
                Ok(meta) if meta.is_dir() => {}
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                _ => return None,
            }
            let mut files = fs::read_dir(snippets).await.ok()?;
            let mut paths = vec![];
            while let Some(file) = files.next_entry().await.ok()? {
                if file.path().extension().is_some_and(|ext| ext == "conf")
                    && !file.file_name().to_string_lossy().starts_with('.')
                {
                    paths.push(file.path());
                }
                if paths.len() > 64 {
                    return None;
                }
            }
            paths.sort();
            for path in paths {
                let snippet = read(&path).await?;
                for line in global_lines(&snippet) {
                    if words(line)
                        .next()
                        .is_some_and(|word| word.eq_ignore_ascii_case("include"))
                    {
                        return None;
                    }
                    result.push_str(line);
                    result.push('\n');
                }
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

fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split('#')
        .next()
        .unwrap_or_default()
        .split([' ', '\t', '='])
        .filter(|word| !word.is_empty())
}

fn global_lines(config: &str) -> impl Iterator<Item = &str> {
    config.lines().take_while(|line| {
        !words(line)
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("match"))
    })
}

fn apply(config: &str, page: &mut ServerEvents) {
    for line in global_lines(config) {
        let mut words = words(line);
        let (Some(key), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        let value = value.trim_matches('"');
        let mut key = key.to_ascii_lowercase();
        if key == "challengeresponseauthentication" {
            key = "kbdinteractiveauthentication".into();
        }
        let (slot, expected) = match key.as_str() {
            "include" | "match" => break,
            "passwordauthentication" => (&mut page.passwords_disabled, "no"),
            "permitrootlogin" => (&mut page.root_disabled, "no"),
            "pubkeyauthentication" => (&mut page.keys_enabled, "yes"),
            "permitemptypasswords" => (&mut page.empty_passwords_disabled, "no"),
            _ => {
                let check = match key.as_str() {
                    "strictmodes" if matches!(value, "yes" | "no") => Some(value == "yes"),
                    "kbdinteractiveauthentication" | "x11forwarding"
                        if matches!(value, "yes" | "no") =>
                    {
                        Some(value == "no")
                    }
                    "hostbasedauthentication" if matches!(value, "yes" | "no") => {
                        Some(value == "no")
                    }
                    "ignorerhosts" if matches!(value, "yes" | "no" | "shosts-only") => {
                        Some(value == "yes")
                    }
                    "permituserenvironment" => Some(value == "no"),
                    "maxauthtries" => value.parse::<u32>().ok().filter(|n| *n > 0).map(|n| n <= 4),
                    "permittunnel"
                        if matches!(value, "yes" | "no" | "point-to-point" | "ethernet") =>
                    {
                        Some(value == "no")
                    }
                    _ => None,
                };
                if let Some(passed) = check {
                    page.ssh_hardening.entry(key).or_insert(passed);
                }
                continue;
            }
        };
        if matches!(value, "yes" | "no")
            || key == "permitrootlogin"
                && matches!(
                    value,
                    "prohibit-password" | "without-password" | "forced-commands-only"
                )
        {
            slot.get_or_insert(value == expected);
        }
    }
}
