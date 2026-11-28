use std::process::Stdio;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use super::{CheckResult, command, network::address};
use crate::uptime_settings::Kind;

pub async fn inspect(kind: Kind, target: &str) -> CheckResult {
    let (tool, args, success, failure) = match kind {
        Kind::SystemService => (
            "systemctl",
            vec!["is-active", "--quiet", "--", target],
            "System service is active",
            "System service is inactive",
        ),
        Kind::Tailscale => (
            "tailscale",
            vec!["ping", "--c=1", "--", target],
            "Tailscale peer responded",
            "Tailscale peer did not respond",
        ),
        Kind::Pm2 => return pm2(target).await,
        _ => return Err("Invalid local monitor type"),
    };
    let status = command(tool)
        .args(args)
        .stdout(Stdio::null())
        .status()
        .await
        .map_err(|_| "Required command is unavailable on this agent")?;
    if !status.success() {
        return Err(failure);
    }
    Ok(success.into())
}

async fn pm2(target: &str) -> CheckResult {
    let mut child = command("pm2")
        .args(["pid", target])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "PM2 is unavailable on this agent")?;
    let mut output = String::new();
    child
        .stdout
        .take()
        .ok_or("PM2 output is unavailable")?
        .take(1024)
        .read_to_string(&mut output)
        .await
        .map_err(|_| "Could not read PM2 status")?;
    let success = child.wait().await.is_ok_and(|status| status.success())
        && output
            .split_whitespace()
            .any(|line| line.parse::<u32>().is_ok_and(|pid| pid > 0));
    success
        .then(|| "PM2 process is running".into())
        .ok_or("PM2 process is stopped or missing")
}

pub async fn sftp(url: &Url) -> CheckResult {
    let (host, port) = address(url, 22)?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    };
    let destination = format!("{}@{host}", url.username());
    let mut child = command("sftp")
        .args([
            "-b",
            "-",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-P",
            &port.to_string(),
            "--",
            &destination,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| "OpenSSH SFTP is unavailable on this agent")?;
    child
        .stdin
        .take()
        .ok_or("SFTP input unavailable")?
        .write_all(b"pwd\n")
        .await
        .map_err(|_| "SFTP request failed")?;
    if !child.wait().await.is_ok_and(|status| status.success()) {
        return Err("SFTP connection or directory check failed");
    }
    Ok("SFTP login and directory check succeeded".into())
}

pub async fn grpc(url: &Url, settings: &crate::uptime_settings::Settings) -> CheckResult {
    let (host, port) = address(url, 0)?;
    let endpoint = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut command = command("grpcurl");
    if url.scheme() == "grpc" {
        command.arg("-plaintext");
    }
    let mut child = command
        .args([
            "-max-msg-sz",
            "1048576",
            "-d",
            "@",
            &endpoint,
            &settings.grpc_method,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "grpcurl is unavailable on this agent")?;
    let body = if settings.body.trim().is_empty() {
        "{}"
    } else {
        &settings.body
    };
    child
        .stdin
        .take()
        .ok_or("gRPC input unavailable")?
        .write_all(body.as_bytes())
        .await
        .map_err(|_| "gRPC request failed")?;
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .ok_or("gRPC output unavailable")?
        .take(1_048_577)
        .read_to_end(&mut output)
        .await
        .map_err(|_| "Could not read gRPC response")?;
    if output.len() > 1_048_576 || !child.wait().await.is_ok_and(|status| status.success()) {
        return Err("gRPC request failed or the response exceeded 1 MiB");
    }
    if !String::from_utf8_lossy(&output).contains(&settings.keyword) {
        return Err("Keyword not found in gRPC response");
    }
    Ok("Keyword found in gRPC response".into())
}

pub async fn oracle(url: &Url) -> CheckResult {
    use super::percent_decode;

    let (host, port) = address(url, 1521)?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    };
    let user = percent_decode(url.username());
    let password = percent_decode(url.password().unwrap_or_default());
    let service = url.path().trim_start_matches('/');
    if user.is_empty()
        || password.is_empty()
        || [&user, &password]
            .iter()
            .any(|value| value.chars().any(|ch| ch == '"' || ch.is_control()))
        || service.is_empty()
        || !service
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_:[]".contains(&byte))
    {
        return Err("Enter a valid Oracle username, password, hostname, and service name");
    }
    let mut client = command("sqlplus")
        .args(["-L", "-S", "/nolog"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| "Oracle SQL*Plus is unavailable on this agent")?;
    let statements = format!(
        "SET DEFINE OFF\nWHENEVER SQLERROR EXIT FAILURE\nWHENEVER OSERROR EXIT FAILURE\nCONNECT \"{user}\"/\"{password}\"@//{host}:{port}/{service}\nSELECT 1 FROM dual;\nEXIT SUCCESS\n"
    );
    client
        .stdin
        .take()
        .ok_or("Oracle input is unavailable")?
        .write_all(statements.as_bytes())
        .await
        .map_err(|_| "Oracle check failed")?;
    if !client.wait().await.is_ok_and(|status| status.success()) {
        return Err("Oracle connection or query failed");
    }
    Ok("Oracle query succeeded".into())
}
