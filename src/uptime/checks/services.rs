use std::time::Duration;

use lettre::{AsyncSmtpTransport, Tokio1Executor, transport::smtp::authentication::Credentials};
use rumqttc::{AsyncClient, Event, MqttOptions, Packet, QoS, Transport};
use sqlx::{Connection, MySqlConnection, PgConnection};
use url::Url;
use uuid::Uuid;

use super::{CheckResult, network::address, percent_decode};
use crate::uptime_settings::{Kind, Settings};

pub async fn smtp(url: &Url) -> CheckResult {
    let (host, port) = address(url, 25)?;
    let mut builder = match url.scheme() {
        "smtps" => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .map_err(|_| "Invalid SMTP TLS settings")?,
        "smtp+starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map_err(|_| "Invalid SMTP TLS settings")?,
        _ => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
    }
    .port(port);
    if !url.username().is_empty() {
        builder = builder.credentials(Credentials::new(
            percent_decode(url.username()),
            percent_decode(url.password().unwrap_or_default()),
        ));
    }
    if !builder
        .build::<Tokio1Executor>()
        .test_connection()
        .await
        .unwrap_or(false)
    {
        return Err("SMTP connection or NOOP failed");
    }
    Ok("SMTP NOOP accepted".into())
}

pub async fn redis(url: &Url) -> CheckResult {
    let client = redis::Client::open(url.as_str()).map_err(|_| "Invalid Redis connection URL")?;
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .map_err(|_| "Redis connection failed")?;
    let response: String = redis::cmd("PING")
        .query_async(&mut connection)
        .await
        .map_err(|_| "Redis PING failed")?;
    if response != "PONG" {
        return Err("Unexpected Redis response");
    }
    Ok("Redis PONG received".into())
}

pub async fn mqtt(url: &Url, settings: &Settings) -> CheckResult {
    let tls = url.scheme() == "mqtts";
    let (host, port) = address(url, if tls { 8883 } else { 1883 })?;
    let mut options = MqttOptions::new(
        format!("nodeye-{}", &Uuid::new_v4().simple().to_string()[..16]),
        host,
        port,
    );
    options.set_keep_alive(Duration::from_secs(10));
    if tls {
        options.set_transport(Transport::tls_with_config(
            rumqttc::TlsConfiguration::Native,
        ));
    }
    if !url.username().is_empty() {
        options.set_credentials(
            percent_decode(url.username()),
            percent_decode(url.password().unwrap_or_default()),
        );
    }
    let (client, mut events) = AsyncClient::new(options, 4);
    client
        .subscribe(&settings.topic, QoS::AtMostOnce)
        .await
        .map_err(|_| "Invalid MQTT topic")?;
    loop {
        match events.poll().await.map_err(|_| "MQTT connection failed")? {
            Event::Incoming(Packet::Publish(message))
                if settings.expected.is_empty()
                    || message.payload.as_ref() == settings.expected.as_bytes() =>
            {
                break;
            }
            Event::Incoming(Packet::SubAck(ack))
                if ack
                    .return_codes
                    .contains(&rumqttc::SubscribeReasonCode::Failure) =>
            {
                return Err("MQTT subscription was rejected");
            }
            _ => {}
        }
    }
    Ok("Matching MQTT message received".into())
}

pub async fn database(mut url: Url, settings: &Settings) -> CheckResult {
    let query = if settings.query.trim().is_empty() {
        "SELECT 1"
    } else {
        &settings.query
    };
    // Operators supply the whole probe query. Execute it verbatim inside the read-only transaction.
    let query = sqlx::AssertSqlSafe(query);
    match settings.kind {
        Kind::Postgres => {
            let mut connection = PgConnection::connect(url.as_str())
                .await
                .map_err(|_| "PostgreSQL connection failed")?;
            let mut check = connection
                .begin_with("BEGIN READ ONLY")
                .await
                .map_err(|_| "PostgreSQL read-only transaction failed")?;
            sqlx::query(query)
                .execute(&mut *check)
                .await
                .map_err(|_| "PostgreSQL query failed")?;
            let _ = check.rollback().await;
        }
        _ => {
            if url.scheme() == "mariadb" {
                url.set_scheme("mysql")
                    .map_err(|_| "Invalid MariaDB connection URL")?;
            }
            let mut connection = MySqlConnection::connect(url.as_str())
                .await
                .map_err(|_| "MySQL connection failed")?;
            sqlx::query("SET TRANSACTION READ ONLY")
                .execute(&mut connection)
                .await
                .map_err(|_| "MySQL read-only transaction failed")?;
            let mut check = connection
                .begin()
                .await
                .map_err(|_| "MySQL read-only transaction failed")?;
            sqlx::query(query)
                .execute(&mut *check)
                .await
                .map_err(|_| "MySQL query failed")?;
            let _ = check.rollback().await;
        }
    }
    Ok("Database query succeeded".into())
}

pub async fn mongodb(url: &Url) -> CheckResult {
    let client = mongodb::Client::with_uri_str(url.as_str())
        .await
        .map_err(|_| "MongoDB connection failed")?;
    client
        .database("admin")
        .run_command(mongodb::bson::doc! { "ping": 1 })
        .await
        .map_err(|_| "MongoDB ping failed")?;
    Ok("MongoDB ping succeeded".into())
}

pub async fn sqlserver(url: &Url) -> CheckResult {
    use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
    use tokio::net::TcpStream;
    use tokio_util::compat::TokioAsyncWriteCompatExt;

    let (host, port) = address(url, 1433)?;
    let mut config = Config::new();
    config.host(host);
    config.port(port);
    config.encryption(EncryptionLevel::Required);
    config.authentication(AuthMethod::sql_server(
        percent_decode(url.username()),
        percent_decode(url.password().unwrap_or_default()),
    ));
    let database = url.path().trim_start_matches('/');
    if !database.is_empty() {
        config.database(percent_decode(database));
    }
    let socket = TcpStream::connect(config.get_addr())
        .await
        .map_err(|_| "SQL Server connection failed")?;
    let mut client = Client::connect(config, socket.compat_write())
        .await
        .map_err(|_| "SQL Server sign-in or TLS failed")?;
    client
        .simple_query("SELECT 1")
        .await
        .map_err(|_| "SQL Server query failed")?
        .into_results()
        .await
        .map_err(|_| "SQL Server query failed")?;
    Ok("SQL Server query succeeded".into())
}

pub async fn kafka(url: &Url, settings: &Settings) -> CheckResult {
    use rskafka::{
        client::{
            ClientBuilder,
            partition::{Compression, UnknownTopicHandling},
        },
        record::Record,
    };

    let (host, port) = address(url, 9092)?;
    let broker = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let client = ClientBuilder::new(vec![broker])
        .build()
        .await
        .map_err(|_| "Kafka connection failed")?;
    let partition = client
        .partition_client(
            settings.topic.as_str(),
            settings.partition,
            UnknownTopicHandling::Error,
        )
        .await
        .map_err(|_| "Kafka partition unavailable")?;
    partition
        .produce(
            vec![Record {
                key: None,
                value: Some(settings.body.as_bytes().to_vec()),
                headers: Default::default(),
                timestamp: chrono::Utc::now(),
            }],
            Compression::NoCompression,
        )
        .await
        .map_err(|_| "Kafka produce failed")?;
    Ok("Kafka acknowledged the message".into())
}
