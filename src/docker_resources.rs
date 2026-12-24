use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    time::Duration,
};

use bollard::{
    ClientVersion, Docker,
    errors::Error,
    models::{ContainerSummaryStateEnum, IpamConfig, Network},
    query_parameters::{
        ListContainersOptions, ListImagesOptions, ListVolumesOptions, PruneBuildOptions,
        PruneImagesOptions, PruneVolumesOptions,
    },
};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyperlocal::{UnixClientExt, Uri};
use nodeye_agent::protocol::{
    ContainerRecord, DockerNetworkPool, DockerPrune, DockerPruneStep, DockerResource,
    DockerResourceList, DockerResources, DockerUsage,
};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::time::{self, Instant};

use crate::{docker_identity, image_updates::canonical_tag};

const LIST_LIMIT: usize = 250;
pub const LIST_INTERVAL: Duration = Duration::from_secs(10);
pub const LIST_TIMEOUT: Duration = Duration::from_secs(10);
pub const VOLUME_SIZE_INTERVAL: Duration = Duration::from_secs(60);
pub const VOLUME_SIZE_TIMEOUT: Duration = Duration::from_secs(10);
const USAGE_RESPONSE_LIMIT: usize = 4 * 1024 * 1024;

pub struct ImageReferences {
    ids: HashSet<String>,
    tags: HashSet<String>,
    has_unknown_id: bool,
}

impl ImageReferences {
    pub fn from_containers(containers: &[ContainerRecord]) -> Self {
        Self {
            ids: containers
                .iter()
                .map(|item| item.image_id.clone())
                .collect(),
            tags: containers
                .iter()
                // A tag can move while the container keeps using its original image.
                .filter(|item| item.image_id.is_empty())
                .filter_map(|item| canonical_tag(&item.image_reference))
                .collect(),
            has_unknown_id: containers.iter().any(|item| item.image_id.is_empty()),
        }
    }

    fn protects(&self, id: &str, tags: &[String]) -> bool {
        self.ids.contains(id)
            || tags
                .iter()
                .filter_map(|tag| canonical_tag(tag))
                .any(|tag| self.tags.contains(&tag))
    }
}

pub async fn list(
    client: &Docker,
    image_references: &ImageReferences,
    deadline: Instant,
) -> DockerResources {
    let (volumes, images, networks) = tokio::join!(
        time::timeout_at(deadline, client.list_volumes(None::<ListVolumesOptions>)),
        time::timeout_at(deadline, client.list_images(None::<ListImagesOptions>)),
        time::timeout_at(deadline, client.list_networks(None)),
    );
    DockerResources {
        volumes: volumes.ok().and_then(Result::ok).map(|response| {
            bounded(response.volumes.into_iter().flatten().map(|volume| {
                DockerResource {
                    id: volume.name,
                    driver: volume.driver,
                    mountpoint: volume.mountpoint,
                    scope: volume
                        .scope
                        .map(|scope| scope.to_string())
                        .unwrap_or_default(),
                    ..Default::default()
                }
            }))
        }),
        images: images.ok().and_then(Result::ok).map(|images| {
            bounded(images.into_iter().flat_map(|image| {
                let unused = if image_references.protects(&image.id, &image.repo_tags) {
                    Some(false)
                } else {
                    (!image_references.has_unknown_id).then_some(true)
                };
                let mut tags = image.repo_tags;
                tags.retain(|tag| !tag.is_empty() && tag != "<none>:<none>");
                if tags.is_empty() {
                    tags.push(String::new());
                }
                tags.into_iter().map(move |name| DockerResource {
                    id: image.id.clone(),
                    name,
                    size_bytes: u64::try_from(image.size).ok(),
                    unused,
                    ..Default::default()
                })
            }))
        }),
        networks: networks
            .ok()
            .and_then(Result::ok)
            .map(|networks| bounded(networks.into_iter().filter_map(network_resource))),
        ..Default::default()
    }
}

fn network_resource(network: Network) -> Option<DockerResource> {
    let id = network.id?;
    let mut pools: Vec<_> = network
        .ipam
        .and_then(|ipam| ipam.config)
        .into_iter()
        .flatten()
        .filter_map(network_pool)
        .collect();
    pools.sort_unstable_by(|left, right| {
        (&left.subnet, &left.gateway).cmp(&(&right.subnet, &right.gateway))
    });
    pools.dedup();
    Some(DockerResource {
        id,
        name: network.name.unwrap_or_default(),
        driver: network.driver.unwrap_or_default(),
        scope: network.scope.unwrap_or_default(),
        pools,
        ..Default::default()
    })
}

fn network_pool(config: IpamConfig) -> Option<DockerNetworkPool> {
    let subnet = config
        .subnet
        .as_deref()
        .and_then(|subnet| {
            let (address, prefix) = subnet.split_once('/')?;
            let address = address.parse::<IpAddr>().ok()?;
            let prefix = prefix.parse::<u8>().ok()?;
            let bits = if address.is_ipv4() { 32 } else { 128 };
            (prefix <= bits).then(|| format!("{address}/{prefix}"))
        })
        .unwrap_or_default();
    let gateway = config
        .gateway
        .and_then(|gateway| gateway.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .unwrap_or_default();
    (!subnet.is_empty() || !gateway.is_empty()).then_some(DockerNetworkPool { subnet, gateway })
}

fn bounded(items: impl Iterator<Item = DockerResource>) -> DockerResourceList {
    let mut items: Vec<_> = items
        .filter(|item| !item.id.is_empty())
        .map(|mut item| {
            item.id.truncate(item.id.floor_char_boundary(256));
            item.name.truncate(item.name.floor_char_boundary(384));
            item.driver.truncate(item.driver.floor_char_boundary(64));
            item.scope.truncate(item.scope.floor_char_boundary(64));
            item
        })
        .collect();
    items.sort_unstable_by(|left, right| {
        (left.unused != Some(true), &left.name, &left.id).cmp(&(
            right.unused != Some(true),
            &right.name,
            &right.id,
        ))
    });
    let limited = items.len() > LIST_LIMIT;
    items.truncate(LIST_LIMIT);
    DockerResourceList { items, limited }
}

#[derive(Default)]
pub struct DiskUsage {
    pub volumes: HashMap<String, VolumeUsage>,
    pub volume_summary: Option<DockerUsage>,
    pub image_summary: Option<DockerUsage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VolumeUsage {
    pub size: i64,
    pub ref_count: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct UsageSummary {
    #[serde(default)]
    active_count: u64,
    #[serde(default)]
    total_count: u64,
    reclaimable: Option<i64>,
}

impl From<UsageSummary> for DockerUsage {
    fn from(value: UsageSummary) -> Self {
        let unused = value.total_count.saturating_sub(value.active_count);
        Self {
            unused,
            reclaimable_bytes: value
                .reclaimable
                .and_then(|bytes| u64::try_from(bytes).ok())
                .or((unused == 0).then_some(0)),
            ..Default::default()
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DiskImage {
    id: String,
    containers: i64,
    size: i64,
    shared_size: i64,
    repo_tags: Option<Vec<String>>,
}

fn image_usage(
    images: &[DiskImage],
    total_size: Option<i64>,
    references: &ImageReferences,
) -> DockerUsage {
    let mut seen = HashSet::new();
    let (unused, retained): (Vec<_>, Vec<_>) = images
        .iter()
        .filter(|image| seen.insert(&image.id))
        .partition(|image| {
            image.containers == 0
                && !references.protects(&image.id, image.repo_tags.as_deref().unwrap_or_default())
        });
    let mut usage = DockerUsage {
        unused: unused.len() as u64,
        ..Default::default()
    };
    if unused.is_empty() {
        usage.reclaimable_bytes = Some(0);
        return usage;
    }
    let total = total_size.and_then(|size| u64::try_from(size).ok());
    // The daemon counts shared data once. With at most one retained image,
    // its size tells us how much of that total must stay.
    if let Some(total) = total
        && retained.len() <= 1
        && let Ok(retained_size) = u64::try_from(retained.first().map_or(0, |image| image.size))
        && let Some(reclaimable) = total.checked_sub(retained_size)
    {
        usage.reclaimable_bytes = Some(reclaimable);
        return usage;
    }
    let Some((unique, shared, _)) = image_sizes(&unused) else {
        return usage;
    };
    // Reclaimed shared data must be counted by at least two unused images.
    let mut minimum = unique;
    let mut maximum = unique.saturating_add(shared / 2);
    if let Some(total) = total
        && let Some((retained_unique, retained_shared, largest_shared)) = image_sizes(&retained)
    {
        let lower =
            minimum.max(total.saturating_sub(retained_unique.saturating_add(retained_shared)));
        let upper =
            maximum.min(total.saturating_sub(retained_unique.saturating_add(largest_shared)));
        if lower <= upper {
            minimum = lower;
            maximum = upper;
        }
    }
    usage.reclaimable_bytes = Some(minimum);
    usage.reclaimable_max_bytes = (maximum > minimum).then_some(maximum);
    usage
}

fn image_sizes(images: &[&DiskImage]) -> Option<(u64, u64, u64)> {
    images.iter().try_fold(
        (0u64, 0u64, 0u64),
        |(unique_sum, shared_sum, largest_shared), image| {
            let size = u64::try_from(image.size).ok()?;
            let shared = u64::try_from(image.shared_size).ok()?;
            Some((
                unique_sum.saturating_add(size.checked_sub(shared)?),
                shared_sum.saturating_add(shared),
                largest_shared.max(shared),
            ))
        },
    )
}

pub async fn disk_usage(
    socket: &str,
    version: ClientVersion,
    image_references: &ImageReferences,
) -> Option<DiskUsage> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Response {
        layers_size: Option<i64>,
        volumes: Option<Vec<Volume>>,
        images: Option<Vec<DiskImage>>,
        volume_usage: Option<VolumeUsageResponse>,
        image_usage: Option<ImageUsage>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Volume {
        name: String,
        usage_data: Option<VolumeUsage>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct VolumeUsageResponse {
        #[serde(flatten)]
        summary: UsageSummary,
        items: Option<Vec<Volume>>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ImageUsage {
        items: Option<Vec<DiskImage>>,
        total_size: Option<i64>,
        #[serde(default)]
        total_count: u64,
    }

    // Legacy Engine versions return rows directly; newer ones put them in the usage summaries.
    let usage: Response =
        read_disk_usage(socket, version, "type=image&type=volume&verbose=true").await?;
    let (volume_summary, volume_items) = usage
        .volume_usage
        .map_or((None, None), |usage| (Some(usage.summary), usage.items));
    let volume_items = usage.volumes.or(volume_items);
    let volumes_reported = volume_items.is_some();
    let volumes: HashMap<_, _> = volume_items
        .into_iter()
        .flatten()
        .filter_map(|volume| Some((volume.name, volume.usage_data?)))
        .collect();
    let measured_volumes = volumes_reported.then(|| {
        let unused: Vec<_> = volumes
            .values()
            .filter(|volume| volume.ref_count == 0)
            .collect();
        DockerUsage {
            unused: unused.len() as u64,
            reclaimable_bytes: unused
                .iter()
                .map(|volume| u64::try_from(volume.size).ok())
                .sum(),
            ..Default::default()
        }
    });
    let volume_summary = volume_summary
        .map(|summary| {
            let mut usage = DockerUsage::from(summary);
            if let Some(measured) = &measured_volumes
                && measured.unused == usage.unused
            {
                usage.reclaimable_bytes = usage.reclaimable_bytes.or(measured.reclaimable_bytes);
            }
            usage
        })
        .or(measured_volumes);
    let (image_total, image_items) = usage.image_usage.map_or((None, None), |usage| {
        (
            usage.total_size,
            usage
                .items
                .or_else(|| (usage.total_count == 0).then(Vec::new)),
        )
    });
    let images = usage.images.or(image_items);
    let image_summary = images
        .as_deref()
        .map(|images| image_usage(images, image_total.or(usage.layers_size), image_references));
    Some(DiskUsage {
        volumes,
        volume_summary,
        image_summary,
    })
}

async fn read_disk_usage<T: DeserializeOwned>(
    socket: &str,
    version: ClientVersion,
    query: &str,
) -> Option<T> {
    let path = format!(
        "/v{}.{}/system/df?{query}",
        version.major_version, version.minor_version
    );
    let client = Client::<_, Empty<Bytes>>::unix();
    let response = client.get(Uri::new(socket, &path).into()).await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let body = Limited::new(response.into_body(), USAGE_RESPONSE_LIMIT)
        .collect()
        .await
        .ok()?
        .to_bytes();
    serde_json::from_slice(&body).ok()
}

async fn image_storage(socket: &str, version: ClientVersion, deadline: Instant) -> Option<u64> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ImageStorage {
        layers_size: Option<u64>,
        image_usage: Option<ImageUsage>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ImageUsage {
        #[serde(default)]
        total_size: u64,
    }

    let deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    let usage: ImageStorage =
        time::timeout_at(deadline, read_disk_usage(socket, version, "type=image"))
            .await
            .ok()??;
    // Docker omits zero sizes. The request asked for the image summary only.
    Some(
        usage
            .image_usage
            .map(|images| images.total_size)
            .or(usage.layers_size)
            .unwrap_or(0),
    )
}

pub async fn prune(client: &Docker, socket: &str, options: DockerPrune) -> Vec<DockerPruneStep> {
    let deadline = Instant::now() + Duration::from_secs(85);
    let mut steps = Vec::new();
    for (selected, resource) in [
        (options.containers, "containers"),
        (options.networks, "networks"),
        (options.images, "images"),
        (options.build_cache, "build_cache"),
        (options.volumes, "volumes"),
    ] {
        if !selected {
            continue;
        }
        let before = if resource == "images" {
            image_storage(socket, client.client_version(), deadline).await
        } else {
            None
        };
        let response = time::timeout_at(
            deadline,
            prune_resource(client, resource, options.all_unused_images),
        )
        .await;
        let outcome = response.ok().and_then(Result::ok);
        let (removed, reclaimed_bytes) = outcome.unwrap_or_default();
        let storage_reduction_bytes = if removed && let Some(before) = before {
            image_storage(socket, client.client_version(), deadline)
                .await
                .map(|after| before.saturating_sub(after))
        } else {
            None
        };
        steps.push(DockerPruneStep {
            resource: resource.into(),
            completed: outcome.is_some(),
            removed,
            reclaimed_bytes,
            storage_reduction_bytes,
        });
        // After an ambiguous response Docker may still be pruning.
        if outcome.is_none() {
            break;
        }
    }
    steps
}

async fn prune_resource(
    client: &Docker,
    resource: &str,
    all_unused_images: bool,
) -> Result<(bool, u64), bollard::errors::Error> {
    fn result<T>(deleted: Option<Vec<T>>, reclaimed: Option<i64>) -> (bool, u64) {
        let bytes = u64::try_from(reclaimed.unwrap_or_default()).unwrap_or_default();
        (
            bytes > 0 || deleted.is_some_and(|items| !items.is_empty()),
            bytes,
        )
    }

    Ok(match resource {
        "containers" => prune_stopped_containers(client).await?,
        "networks" => {
            let output = client.prune_networks(None).await?;
            result(output.networks_deleted, None)
        }
        "images" => {
            let output = client
                .prune_images(Some(PruneImagesOptions {
                    filters: Some(
                        [("dangling".into(), vec![(!all_unused_images).to_string()])].into(),
                    ),
                }))
                .await?;
            result(output.images_deleted, output.space_reclaimed)
        }
        "build_cache" => {
            let output = client
                .prune_build(Some(PruneBuildOptions {
                    all: Some(true),
                    ..Default::default()
                }))
                .await?;
            result(output.caches_deleted, output.space_reclaimed)
        }
        "volumes" => {
            let output = client
                .prune_volumes(Some(PruneVolumesOptions {
                    filters: Some([("all".into(), vec!["true".into()])].into()),
                }))
                .await?;
            result(output.volumes_deleted, output.space_reclaimed)
        }
        _ => unreachable!("prune resource selected internally"),
    })
}

async fn prune_stopped_containers(client: &Docker) -> Result<(bool, u64), Error> {
    let candidates = client
        .list_containers(Some(ListContainersOptions {
            all: true,
            size: true,
            filters: Some(HashMap::from([(
                "status".into(),
                ["created", "exited", "dead"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            )])),
            ..Default::default()
        }))
        .await?;
    let mut removed = false;
    let mut bytes: u64 = 0;
    // The prune endpoint cannot exclude legacy agent containers by exact ID.
    for container in candidates {
        let Some(id) = container.id else { continue };
        if !matches!(
            container.state,
            Some(
                ContainerSummaryStateEnum::CREATED
                    | ContainerSummaryStateEnum::EXITED
                    | ContainerSummaryStateEnum::DEAD
            )
        ) {
            continue;
        }
        let current = match client.inspect_container(&id, None).await {
            Ok(current) => current,
            Err(Error::DockerResponseServerError {
                status_code: 404, ..
            }) => continue,
            Err(error) => return Err(error),
        };
        if docker_identity::inspected_agent(&current)
            || docker_identity::is_worker(
                current
                    .config
                    .as_ref()
                    .and_then(|config| config.labels.as_ref()),
            )
        {
            continue;
        }
        match client.remove_container(&id, None).await {
            Ok(()) => {
                removed = true;
                bytes = bytes.saturating_add(
                    u64::try_from(container.size_rw.unwrap_or_default()).unwrap_or_default(),
                );
            }
            // A concurrent start or remove took ownership of this container.
            Err(Error::DockerResponseServerError {
                status_code: 404 | 409,
                ..
            }) => {}
            Err(error) => return Err(error),
        }
    }
    Ok((removed, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_inventory_keeps_subnets_with_their_gateways() {
        let network = serde_json::from_value(serde_json::json!({
            "Id": "bridge",
            "IPAM": {"Config": [
                {"Subnet": "fd00:0::/64", "Gateway": "fd00:0::1"},
                {"Subnet": "172.22.0.0/16", "Gateway": "172.22.0.1"},
                {"Subnet": "172.23.0.0/16"},
                {"Subnet": "172.24.0.0/64", "Gateway": "::"}
            ]}
        }))
        .unwrap();
        let resource = network_resource(network).unwrap();
        let pools: Vec<_> = resource
            .pools
            .iter()
            .map(|pool| (pool.subnet.as_str(), pool.gateway.as_str()))
            .collect();
        assert_eq!(
            pools,
            [
                ("172.22.0.0/16", "172.22.0.1"),
                ("172.23.0.0/16", ""),
                ("fd00::/64", "fd00::1")
            ]
        );
    }

    #[test]
    fn reports_zero_when_docker_omits_reclaimable_bytes_with_no_unused_volumes() {
        for payload in [r#"{"ActiveCount":4,"TotalCount":4}"#, "{}"] {
            let summary: UsageSummary = serde_json::from_str(payload).unwrap();
            let usage = DockerUsage::from(summary);
            assert_eq!(usage.unused, 0);
            assert_eq!(usage.reclaimable_bytes, Some(0));
        }
    }

    #[test]
    fn includes_shared_layers_when_all_images_are_unused() {
        let images: Vec<DiskImage> = serde_json::from_value(serde_json::json!([
            {"Id":"first","Containers":0,"Size":150,"SharedSize":100,"RepoTags":["first:latest"]},
            {"Id":"second","Containers":0,"Size":175,"SharedSize":100,"RepoTags":["second:latest"]}
        ]))
        .unwrap();

        let usage = image_usage(&images, Some(225), &ImageReferences::from_containers(&[]));
        assert_eq!(usage.unused, 2);
        assert_eq!(usage.reclaimable_bytes, Some(225));
    }

    #[test]
    fn subtracts_the_only_retained_image_from_total_usage() {
        let images: Vec<DiskImage> = serde_json::from_value(serde_json::json!([
            {"Id":"first","Containers":0,"Size":150,"SharedSize":100,"RepoTags":[]},
            {"Id":"second","Containers":0,"Size":175,"SharedSize":100,"RepoTags":[]},
            {"Id":"retained","Containers":1,"Size":50,"SharedSize":0,"RepoTags":[]}
        ]))
        .unwrap();

        let usage = image_usage(&images, Some(275), &ImageReferences::from_containers(&[]));
        assert_eq!(usage.unused, 2);
        assert_eq!(usage.reclaimable_bytes, Some(225));
    }

    #[test]
    fn reports_a_range_when_shared_layers_may_stay_after_prune() {
        let images: Vec<DiskImage> = serde_json::from_value(serde_json::json!([
            {"Id":"first","Containers":0,"Size":150,"SharedSize":100,"RepoTags":[]},
            {"Id":"second","Containers":0,"Size":175,"SharedSize":100,"RepoTags":[]},
            {"Id":"kept-a","Containers":1,"Size":250,"SharedSize":200,"RepoTags":[]},
            {"Id":"kept-b","Containers":1,"Size":450,"SharedSize":200,"RepoTags":[]}
        ]))
        .unwrap();

        let usage = image_usage(&images, Some(725), &ImageReferences::from_containers(&[]));
        assert_eq!(usage.unused, 2);
        assert_eq!(usage.reclaimable_bytes, Some(125));
        assert_eq!(usage.reclaimable_max_bytes, Some(225));
    }

    #[test]
    fn counts_a_moved_tag_as_unused_when_only_the_original_image_is_in_use() {
        let references = ImageReferences::from_containers(&[ContainerRecord {
            image_id: "old".into(),
            image_reference: "postgres:17-alpine".into(),
            ..Default::default()
        }]);
        let images: Vec<DiskImage> = serde_json::from_value(serde_json::json!([
            {"Id":"old","Containers":0,"Size":400,"SharedSize":20,"RepoTags":null},
            {"Id":"retagged","Containers":0,"Size":400,"SharedSize":20,
                "RepoTags":["docker.io/library/postgres:17-alpine"]},
            {"Id":"dangling","Containers":0,"Size":100,"SharedSize":80,"RepoTags":null},
            {"Id":"unused","Containers":0,"Size":50,"SharedSize":25,"RepoTags":["redis:latest"]},
            {"Id":"unused","Containers":0,"Size":50,"SharedSize":25,"RepoTags":["redis:stable"]},
            {"Id":"used","Containers":1,"Size":50,"SharedSize":0,"RepoTags":null}
        ]))
        .unwrap();

        let usage = image_usage(&images, None, &references);
        assert_eq!(usage.unused, 3);
        assert_eq!(usage.reclaimable_bytes, Some(425));
    }

    #[test]
    fn protects_configured_tags_when_docker_omits_the_image_id() {
        let references = ImageReferences::from_containers(&[ContainerRecord {
            image_reference: "postgres:17-alpine".into(),
            ..Default::default()
        }]);
        assert!(references.protects("unknown", &["docker.io/library/postgres:17-alpine".into()]));
    }
}
