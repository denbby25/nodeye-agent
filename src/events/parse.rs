use nodeye_agent::protocol::ServerEvent;
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    net::IpAddr,
};

pub(super) struct Entry {
    pub row: ServerEvent,
    pub fingerprint: String,
    pub user: Option<String>,
}

fn address(text: &str) -> String {
    text.split_whitespace()
        .filter_map(|word| {
            let value = word
                .rsplit('=')
                .next()?
                .trim_matches(['[', ']', ',', ';', '\'', '"']);
            value
                .parse::<IpAddr>()
                .ok()
                .or_else(|| value.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
        })
        .next()
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

fn login<'a>(service: &str, message: &'a str) -> Option<&'a str> {
    let user = match service {
        "sshd" | "sshd-session" | "sshd-auth" if message.starts_with("Accepted ") => {
            message.split_once(" for ")?.1.split_whitespace().next()?
        }
        "dropbear"
            if message.starts_with("Password auth succeeded")
                || message.starts_with("Pubkey auth succeeded") =>
        {
            message.split('\'').nth(1)?
        }
        "login" | "gdm-password" | "sddm-helper" | "lightdm"
            if message.starts_with("pam_unix(") =>
        {
            message
                .split_once(":session): session opened for user ")?
                .1
                .split([' ', '('])
                .next()?
        }
        _ => return None,
    };
    (!user.is_empty()
        && user.len() <= 128
        && !user.chars().any(|c| c.is_whitespace() || c.is_control()))
    .then_some(user)
}

fn category(service: &str, text: &str) -> &'static str {
    let has = |terms: &[&str]| terms.iter().any(|term| text.contains(term));
    let source = |terms: &[&str]| terms.iter().any(|term| service.contains(term));
    // OpenSSH emits both a PAM diagnostic and a definitive Failed record
    // for a single password attempt. Only count the latter.
    if service.starts_with("sshd") && text.starts_with("pam_") {
        return "authentication";
    }
    if service.starts_with("sshd") && text.ends_with("[preauth]") {
        return "failed_login";
    }
    if source(&["sshd", "dropbear", "login", "gdm", "lightdm", "sddm"])
        && (text.starts_with("failed ")
            || has(&[
                "bad password attempt",
                "failed login",
                "authentication failure",
                "login incorrect",
                "invalid password",
            ]))
    {
        return "failed_login";
    }
    if (source(&["fail2ban", "sshguard", "crowdsec"]) && has(&[" ban ", "blocking ", "blocked "]))
        || has(&[
            "[ufw block]",
            "[ufw reject]",
            "final_reject:",
            "iptables drop",
            "[drop]",
        ])
    {
        return "blocked_ip";
    }
    if source(&[
        "ufw",
        "firewalld",
        "iptables",
        "nftables",
        "fail2ban",
        "sshguard",
        "crowdsec",
    ]) || has(&["[ufw ", "firewall", "iptables"])
    {
        return "firewall";
    }
    if source(&["cron", "anacron", "atd"]) || has(&[".timer:"]) {
        return "scheduled";
    }
    if matches!(service, "sudo" | "su" | "pkexec" | "doas") || source(&["polkit"]) {
        return "privilege";
    }
    if source(&[
        "useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod", "passwd", "chage",
    ]) {
        return "accounts";
    }
    if source(&[
        "sshd", "dropbear", "login", "pam", "gdm", "lightdm", "sddm", "sssd", "kerberos",
    ]) || has(&["pam_unix(", "authentication"])
    {
        return "authentication";
    }
    if source(&["audit", "apparmor", "selinux", "aide", "clam", "security"])
        || has(&["apparmor=", "avc: ", "selinux", "audit("])
    {
        return "security";
    }
    if source(&[
        "apt",
        "dpkg",
        "dnf",
        "yum",
        "pacman",
        "zypper",
        "zypp",
        "apk",
        "unattended",
        "rpm",
        "snapd",
        "packagekit",
    ]) {
        return "packages";
    }
    if source(&["dockerd", "containerd", "podman", "kube", "crio", "lxc"]) {
        return "containers";
    }
    if source(&["shutdown", "reboot", "systemd-shutdown"])
        || has(&[
            "linux version ",
            "system is rebooting",
            "system is powering down",
            "startup finished",
            "shutting down",
            "power-off",
            "system boot",
        ])
    {
        return "boot";
    }
    if has(&[
        "out of memory",
        "oom-kill",
        "killed process",
        "memory pressure",
        "oom_reaper",
        "cpu pressure",
        "swap space",
    ]) {
        return "resources";
    }
    if source(&["smartd", "udisks", "mount", "fsck", "mdadm", "zfs", "lvm"])
        || has(&[
            "ext4-",
            "xfs ",
            "btrfs",
            "nvme",
            "i/o error",
            "file system",
            "no space left",
            "filesystem",
            "disk quota",
        ])
    {
        return "storage";
    }
    if source(&[
        "network",
        "dhcp",
        "resolved",
        "wpa_",
        "dnsmasq",
        "wireguard",
        "openvpn",
        "named",
        "sslh",
    ]) || has(&[
        "link is ",
        "link becomes",
        "network is ",
        "eth0:",
        "tcp:",
        "ipv6:",
    ]) {
        return "network";
    }
    if source(&["chrony", "ntpd", "timesync", "timedate"]) {
        return "time";
    }
    if source(&["udev", "thermal", "acpid", "upower"])
        || has(&[
            "usb ",
            "thermal",
            "temperature",
            "hardware error",
            "acpi:",
            "machine check",
        ])
    {
        return "hardware";
    }
    if source(&["coredump"]) || has(&["segfault", "core dumped", "general protection fault"]) {
        return "crash";
    }
    if service == "kernel" {
        return "kernel";
    }
    if source(&["systemd", "init", "openrc", "supervisor", "runit"]) {
        return "services";
    }
    if source(&["nginx", "apache", "httpd", "caddy", "haproxy"]) {
        return "web";
    }
    if source(&["mysql", "maria", "postgres", "mongo", "redis"]) {
        return "database";
    }
    if source(&["postfix", "exim", "dovecot", "sendmail"]) {
        return "mail";
    }
    "other"
}

fn level(category: &str, text: &str, priority: Option<u8>) -> &'static str {
    let contains = |terms: &[&str]| terms.iter().any(|t| text.contains(t));
    if category == "successful_login" {
        return "success";
    }
    if matches!(category, "failed_login" | "crash")
        || matches!(priority, Some(0..=3))
        || contains(&[
            "error",
            "failed",
            "failure",
            "denied",
            "critical",
            "panic",
            "fatal",
            "out of memory",
            "segfault",
            "timed out",
        ])
    {
        return "error";
    }
    if category == "blocked_ip"
        || priority == Some(4)
        || contains(&[
            "warning", "warn:", "degraded", "invalid", "blocked", "pressure",
        ])
    {
        return "warning";
    }
    if contains(&[
        "succeeded",
        "successfully",
        "completed successfully",
        " success",
    ]) || text.starts_with("started ")
    {
        return "success";
    }
    "info"
}

fn safe_message(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    let end = [
        "command=",
        "commandline:",
        "cmd=",
        "cmdline=",
        "bearer ",
        "://",
        "token:",
        "password:",
        "apikey=",
        "api-key=",
        "type=execve ",
        "cmd (",
        "password=",
        "passwd=",
        "token=",
        "secret=",
        "authorization:",
        "api_key=",
        "private key",
        "?",
        "proctitle=",
    ]
    .into_iter()
    .filter_map(|term| lower.find(term))
    .min();
    let safe = end.map_or(message, |i| &message[..i]);
    let mut result: String = safe
        .chars()
        .filter(|c| !c.is_control())
        .take(1024)
        .collect();
    if end.is_some() {
        result.push_str("[redacted]");
    }
    result
}

pub(super) fn entry(
    at: i64,
    service: &str,
    message: &str,
    priority: Option<u8>,
    trusted: bool,
) -> Entry {
    let service: String = service
        .split('[')
        .next()
        .unwrap_or_default()
        .chars()
        .take(80)
        .collect();
    let name = service.to_ascii_lowercase();
    let user = trusted
        .then(|| login(&name, message))
        .flatten()
        .map(str::to_owned);
    let text = message.to_ascii_lowercase();
    let category = if user.is_some() {
        "successful_login"
    } else {
        category(&name, &text)
    };
    let mut hash = DefaultHasher::new();
    category.hash(&mut hash);
    name.hash(&mut hash);
    let ip = address(message);
    let message = if category == "failed_login" && name.starts_with("sshd") {
        safe_message(message.split_once(" from ").map_or(message, |(m, _)| m))
    } else {
        safe_message(message)
    };
    message.hash(&mut hash);
    ip.hash(&mut hash);
    Entry {
        fingerprint: format!("{:x}", hash.finish()),
        user,
        row: ServerEvent {
            observed_at_millis: at,
            category: category.into(),
            level: level(category, &text, priority).into(),
            service,
            message,
            ip,
            ..Default::default()
        },
    }
}
