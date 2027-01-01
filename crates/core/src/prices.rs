//! On-demand list prices of the VMs that jobs run on (`prices.json`, written by
//! `scripts/update-prices.py`), for enforcing the compute budget of a grant. What funders pay may be
//! less (spot capacity, discounts); network traffic is not included.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::compute::{Role, WorkerRelease};
use crate::policy::ComputeChoice;

#[derive(Deserialize)]
struct Prices {
    gcp: BTreeMap<String, Region>,
    aws: BTreeMap<String, Region>,
}

#[derive(Deserialize)]
struct Region {
    /// Per GB and hour, of the disk type that jobs use.
    disk_gb: f64,
    vm: BTreeMap<String, f64>,
}

static PRICES: LazyLock<Prices> = LazyLock::new(|| serde_json::from_str(include_str!("prices.json")).expect("prices.json"));

/// A public IPv4 address, the same at both clouds and in all regions.
const IPV4_USD_PER_HOUR: f64 = 0.005;
/// The boot disk of each VM.
const BOOT_DISK_GB: u32 = 20;

fn regions(cloud: ComputeChoice) -> &'static BTreeMap<String, Region> {
    match cloud {
        ComputeChoice::Gcp => &PRICES.gcp,
        ComputeChoice::Aws => &PRICES.aws,
    }
}

/// What both VMs of a job cost per hour in an AWS region or a Google Cloud region or zone. An error if
/// they cannot run there: an AMI exists only in the regions it is published in, while Google Cloud
/// images are global.
pub fn job_usd_per_hour(release: &WorkerRelease, cloud: ComputeChoice, place: &str) -> Result<f64> {
    Ok(vm_usd_per_hour(release, cloud, place, Role::Proxy)? + vm_usd_per_hour(release, cloud, place, Role::Sandbox)?)
}

/// What one VM of a job costs per hour, like [`job_usd_per_hour`].
pub fn vm_usd_per_hour(release: &WorkerRelease, cloud: ComputeChoice, place: &str, role: Role) -> Result<f64> {
    if cloud == ComputeChoice::Aws && !release.aws_amis.contains_key(place) {
        let published: Vec<_> = release.aws_amis.keys().map(String::as_str).collect();
        match published[..] {
            [] => bail!("the worker VMs cannot run on AWS yet: no worker image is published there"),
            _ => bail!("the worker VMs cannot run in {place}, only in {}: the worker image is published there", published.join(", ")),
        }
    }
    let table = regions(cloud);
    let region = table
        .get(place)
        .or_else(|| table.get(place.rsplit_once('-')?.0))
        .with_context(|| format!("no list prices are known for {place}; choose another region"))?;
    let vm_type = release.vm_type(cloud, role);
    let vm = region.vm.get(vm_type).with_context(|| format!("{vm_type} has no list price in {place}; choose another region"))?;
    Ok(vm + region.disk_gb * f64::from(BOOT_DISK_GB + release.disk_gb(role)) + IPV4_USD_PER_HOUR)
}

/// [`job_usd_per_hour`] by region, where the VMs are available.
pub fn by_region(release: &WorkerRelease, cloud: ComputeChoice) -> BTreeMap<&'static str, f64> {
    regions(cloud).keys().filter_map(|r| Some((r.as_str(), job_usd_per_hour(release, cloud, r).ok()?))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_cost_what_their_vms_and_disks_cost() {
        let release: WorkerRelease = serde_json::from_str(r#"{"gcp_image": "i"}"#).unwrap();
        let region = &PRICES.gcp["us-central1"];
        let expected = region.vm["e2-small"] + region.vm["e2-standard-2"] + 150.0 * region.disk_gb + 0.01;
        let price = |place| job_usd_per_hour(&release, ComputeChoice::Gcp, place);
        assert!((price("us-central1-a").unwrap() - expected).abs() < 1e-9);
        assert_eq!(price("us-central1").unwrap(), price("us-central1-a").unwrap());
        assert!((0.1..0.5).contains(&expected), "{expected}");
        assert!(price("mars-north1-a").is_err() && price("").is_err());
    }

    #[test]
    fn aws_vms_run_only_where_the_image_is_published() {
        let none: WorkerRelease = serde_json::from_str(r#"{"gcp_image": "i"}"#).unwrap();
        assert!(by_region(&none, ComputeChoice::Aws).is_empty());
        assert!(job_usd_per_hour(&none, ComputeChoice::Aws, "us-east-1").is_err());
        let release = WorkerRelease { aws_amis: [("us-east-1".into(), "ami-1".into())].into(), ..none };
        assert!(job_usd_per_hour(&release, ComputeChoice::Aws, "us-east-1").unwrap() > 0.1);
        assert_eq!(by_region(&release, ComputeChoice::Aws).into_keys().collect::<Vec<_>>(), ["us-east-1"]);
        let e = job_usd_per_hour(&release, ComputeChoice::Aws, "us-east-2").unwrap_err().to_string();
        assert!(e.contains("us-east-2, only in us-east-1"), "{e}");
        let unknown = WorkerRelease { aws_instance_type: "x9.huge".into(), ..release };
        assert!(by_region(&unknown, ComputeChoice::Aws).is_empty());
    }
}
