// Google Cloud regions. The supervisor takes a zone; which one makes no difference to funders.

// Regions without a zone "a".
const FIRST_ZONE = { "europe-west1": "b", "us-east1": "b" };
// On Google's price list, but without zones that offer the VMs (2026-12).
const UNAVAILABLE = ["us-west8"];

export const DEFAULT_GCP_REGION = "us-central1";

// The regions to offer, of those that the supervisor knows prices for.
export const gcpRegions = (prices) => Object.keys(prices).filter((r) => !UNAVAILABLE.includes(r)).sort();

export const gcpZone = (region) => `${region}-${FIRST_ZONE[region] ?? "a"}`;
