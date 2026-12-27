#!/usr/bin/env python3
"""Writes crates/core/src/prices.json: on-demand list prices of the VMs that jobs may use, for the
compute budget of grants. Run it from time to time, or after adding a machine type below, and check the diff.

There is no price API without an account at either cloud, so this reads what their public pricing
pages load. It fails rather than guess if they change."""
import gzip
import json
import re
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "crates/core/src/prices.json"
GCP_TYPES = ["e2-small", "e2-medium", "e2-standard-2", "e2-standard-4", "e2-standard-8", "e2-standard-16"]
# Only types whose NitroTPM can attest: test a new one with scripts/test-aws-worker-image.sh. Older ones like T3 cannot.
AWS_TYPES = ["t8i.small", "m8i.large", "m8i.xlarge", "m8i.2xlarge", "m8i.4xlarge", "m7i.large", "m7i.xlarge", "m7i.2xlarge", "m7i.4xlarge"]
GCP_PAGE = "https://cloud.google.com/products/compute/pricing/general-purpose"
GCP_DISKS = "https://cloud.google.com/compute/disks-image-pricing"
AWS = "https://b0.p.awsstatic.com"
HOURS_PER_MONTH = 730


def fetch(url):
    req = urllib.request.Request(url, headers={"Accept-Encoding": "gzip", "User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        body = r.read()
    return (gzip.decompress(body) if body[:2] == b"\x1f\x8b" else body).decode()


def strings(node):
    if isinstance(node, str):
        yield re.sub(r"<[^>]+>", "", node).strip()
    elif isinstance(node, list):
        for child in node:
            yield from strings(child)


def region_tables(node):
    """(region, rows) of every table on a Google pricing page: [header, rows, "Iowa (us-central1)"]."""
    if not isinstance(node, list):
        return
    if len(node) > 2 and isinstance(node[1], list) and isinstance(node[2], str):
        if m := re.search(r"\(([a-z]+-[a-z]+[0-9]+)\)$", node[2]):
            yield m[1], [list(strings(row)) for row in node[1]]
    for child in node:
        yield from region_tables(child)


def google(url, wanted, unit):
    """{region: {wanted name: USD}}, from rows whose first price is per `unit`."""
    page = fetch(url)
    start = page.index("data:", page.index("AF_initDataCallback(")) + len("data:")
    out = {}
    for region, rows in region_tables(json.JSONDecoder().raw_decode(page[start:])[0]):
        for row in rows:
            price = next((c for c in row if c.startswith("$")), "")
            m = re.fullmatch(r"\$([0-9.]+) / 1 " + unit, price)
            if row and row[0] in wanted and m:
                known = out.setdefault(region, {}).setdefault(row[0], float(m[1]))
                assert abs(known - float(m[1])) < 1e-9, f"two prices for {row[0]} in {region}"
    return out


def gcp():
    vms = google(GCP_PAGE, GCP_TYPES, "hour")
    disks = google(GCP_DISKS, ["Balanced provisioned space"], "gibibyte hour")
    return {
        r: {"disk_gb": disks[r]["Balanced provisioned space"], "vm": vms[r]}
        for r in sorted(vms) if r in disks and len(vms[r]) == len(GCP_TYPES)
    }


def aws():
    policy = (OUT.parent / "policy.rs").read_text()
    regions = re.findall(r'"([a-z0-9-]+)"', re.search(r"AWS_STANDARD_REGIONS: &\[&str\] = &\[(.*?)\];", policy, re.S)[1])
    names = {v["code"]: k for k, v in json.loads(fetch(f"{AWS}/locations/1.0/aws/current/locations.json")).items()}
    disks = json.loads(fetch(f"{AWS}/pricing/2.0/meteredUnitMaps/ec2/USD/current/ebs.json"))["regions"]

    def one(region):
        name = names[region]
        url = f"{AWS}/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/{urllib.parse.quote(name)}/Linux/index.json"
        rows = json.loads(fetch(url))["regions"][name].values()
        vm = {r["Instance Type"]: float(r["price"]) for r in rows if r["Instance Type"] in AWS_TYPES}
        return region, {"disk_gb": round(float(disks[name]["Storage General Purpose gp3 GB Mo"]["price"]) / HOURS_PER_MONTH, 9), "vm": dict(sorted(vm.items()))}

    with ThreadPoolExecutor(8) as pool:
        return dict(sorted(pool.map(one, regions)))


def main():
    prices = {"as_of": date.today().isoformat(), "unit": "USD per hour; disk_gb: USD per GB and hour", "gcp": gcp(), "aws": aws()}
    assert len(prices["gcp"]) > 30 and len(prices["aws"]) > 25, "regions are missing"
    OUT.write_text(json.dumps(prices, indent=1) + "\n")
    print(f"{len(prices['gcp'])} Google Cloud and {len(prices['aws'])} AWS regions")


if __name__ == "__main__":
    main()
