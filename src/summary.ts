// The summary: the 8 facts that a reader looks for first. The page shows them at the top, and the JSON output has them in `summary`.

import os from "node:os";

import { INSTANCE_ID, ROW_LABELS } from "./collect.ts";
import { CPU_QUOTA_LABEL } from "./linux.ts";
import { findNumber, toRowId, type JsonValue, type Row, type Section } from "./rows.ts";
import { NOT_RUN_TEXT } from "./config.ts";
import { formatBytes, formatDuration } from "./text.ts";

/** One fact of the summary. */
export interface SummaryItem {
  label: string;
  value: string;
  detail: string;
  /** The machine values for the summary of the JSON output. */
  facts: Record<string, JsonValue>;
  /** The link to the row or the section that holds the full value. */
  href: string;
  /** The name of the probe result that fills the item. The item has no data until the reader runs the probe. */
  probeKey?: string;
}

/** A platform that the summary can name, the variable that shows it, and the variable that holds its region. */
interface Platform {
  name: string;
  variable: string;
  regionVariable?: string;
}

// Each platform sets its variable in the environment of the process. The first match wins.
const PLATFORMS: Platform[] = [
  { name: "Vercel", variable: "VERCEL", regionVariable: "VERCEL_REGION" },
  { name: "AWS Lambda", variable: "AWS_LAMBDA_FUNCTION_NAME", regionVariable: "AWS_REGION" },
  { name: "AWS ECS", variable: "ECS_CONTAINER_METADATA_URI_V4", regionVariable: "AWS_REGION" },
  { name: "Google Cloud Run", variable: "K_SERVICE" },
  { name: "Fly.io", variable: "FLY_APP_NAME", regionVariable: "FLY_REGION" },
  { name: "Railway", variable: "RAILWAY_PROJECT_ID", regionVariable: "RAILWAY_REPLICA_REGION" },
  { name: "Render", variable: "RENDER" },
  { name: "Heroku", variable: "DYNO" },
  { name: "Azure App Service", variable: "WEBSITE_SITE_NAME", regionVariable: "REGION_NAME" },
  { name: "Kubernetes", variable: "KUBERNETES_SERVICE_HOST" },
];

// The region variables that more than one platform uses.
const REGION_VARIABLES = ["AWS_REGION", "AWS_DEFAULT_REGION"];

/**
 * Builds the summary from the sections. Each item links to the row with the full value.
 * Each text value that comes from the environment or from a system file comes from a row, so the summary of redacted sections has the redacted values.
 * The numbers of the host, such as the memory total, come from Node.js.
 *
 * @param sections The sections of the page.
 * @returns The 8 items of the summary, in the order of the page.
 *
 * @example
 * buildSummary(sections)[2]; // { label: "Memory", value: "512.00 MiB", detail: "Memory limit. Host: 2.00 GiB", facts: { usableMemory: 536870912 }, href: "#memory-Memory-limit" }
 */
export function buildSummary(sections: Section[]): SummaryItem[] {
  const rows = Object.fromEntries(sections.map((section) => [section.id, section.rows]));

  return [
    getPlatformItem(rows.env),
    getRegionItem(rows.env),
    getMemoryItem(rows.memory),
    getCpuItem(rows.container),
    getInstanceItem(rows.instance),
    // The egress address has no value until the reader runs the outbound probe, because the page sends no request to a different host by itself.
    { label: "Egress IP", value: NOT_RUN_TEXT, detail: "Run the outbound probe", facts: {}, href: "#outbound", probeKey: "egress" },
    { label: "Node.js", value: process.versions.node, detail: `${os.platform()} ${os.arch()}`, facts: { node: process.versions.node }, href: `#${toRowId("runtime", ROW_LABELS.nodeVersion)}` },
    getOsItem(rows.os),
  ];
}

/**
 * Finds the platform that runs the process, from the variable that each platform sets.
 *
 * @param envRows The rows of the Environment section.
 * @returns The platform, or `undefined` if no known variable is set.
 *
 * @example
 * findPlatform([{ label: "VERCEL", value: "1" }]); // { name: "Vercel", variable: "VERCEL", regionVariable: "VERCEL_REGION" }
 */
function findPlatform(envRows: Row[]): Platform | undefined {
  return PLATFORMS.find((platform) => envRows.some((row) => row.label === platform.variable && row.value));
}

/**
 * Builds the "Platform" item.
 *
 * @param envRows The rows of the Environment section.
 * @returns The item with the name of the platform, or with the text that no platform shows.
 *
 * @example
 * getPlatformItem([{ label: "VERCEL", value: "1" }]).value; // "Vercel"
 */
function getPlatformItem(envRows: Row[]): SummaryItem {
  const platform = findPlatform(envRows);

  if (!platform) {
    return { label: "Platform", value: "Not detected", detail: "No known platform variable is set", facts: { platform: null }, href: "#env" };
  }

  return { label: "Platform", value: platform.name, detail: `From the variable ${platform.variable}`, facts: { platform: platform.name }, href: `#${toRowId("env", platform.variable)}` };
}

/**
 * Builds the "Region" item from the region variable of the platform, or from a region variable that more than one platform uses.
 *
 * @param envRows The rows of the Environment section.
 * @returns The item with the region, or with the text that no region variable is set.
 *
 * @example
 * getRegionItem([{ label: "AWS_REGION", value: "us-east-1" }]).value; // "us-east-1"
 */
function getRegionItem(envRows: Row[]): SummaryItem {
  // The variable of the platform comes first, because a platform can also set a region variable of a different platform.
  const variables = [findPlatform(envRows)?.regionVariable, ...REGION_VARIABLES];
  const region = variables.map((variable) => envRows.find((row) => row.label === variable)).find((row) => row?.value);

  if (!region) {
    return { label: "Region", value: "Not available", detail: "No region variable is set", facts: { region: null }, href: "#env" };
  }

  return { label: "Region", value: region.value, detail: `From the variable ${region.label}`, facts: { region: region.value }, href: `#${toRowId("env", region.label)}` };
}

/**
 * Builds the "Memory" item: the memory that the process can use.
 *
 * @param memoryRows The rows of the Memory section.
 * @returns The item with the memory limit, or with the total of the host if no limit applies.
 *
 * @example
 * getMemoryItem(memoryRows).facts; // { usableMemory: 536870912 }
 */
function getMemoryItem(memoryRows: Row[]): SummaryItem {
  const total = os.totalmem();
  const limit = findNumber(memoryRows, ROW_LABELS.memoryLimit);

  if (limit === undefined) {
    return { label: "Memory", value: formatBytes(total), detail: "Total of the host, no limit", facts: { usableMemory: total }, href: `#${toRowId("memory", ROW_LABELS.memoryTotal)}` };
  }

  return { label: "Memory", value: formatBytes(limit), detail: `Memory limit. Host: ${formatBytes(total)}`, facts: { usableMemory: limit }, href: `#${toRowId("memory", ROW_LABELS.memoryLimit)}` };
}

/**
 * Builds the "CPUs" item: the CPUs that the process can use.
 *
 * @param containerRows The rows of the Container section.
 * @returns The item with the CPU quota of the cgroup, or with the CPU count of the host if no quota applies.
 *
 * @example
 * getCpuItem(containerRows).facts; // { usableCpus: 0.5 }
 */
function getCpuItem(containerRows: Row[]): SummaryItem {
  const count = os.availableParallelism();
  const quota = findNumber(containerRows, CPU_QUOTA_LABEL);

  if (quota === undefined) {
    return { label: "CPUs", value: String(count), detail: os.cpus()[0]?.model ?? "unknown", facts: { usableCpus: count }, href: "#cpu" };
  }

  return { label: "CPUs", value: quota.toFixed(2), detail: `CPU quota. Host: ${count} CPUs`, facts: { usableCpus: quota }, href: `#${toRowId("container", CPU_QUOTA_LABEL)}` };
}

/**
 * Builds the "Instance" item: the ID of this process, its uptime, and the start type of the request.
 *
 * @param instanceRows The rows of the Instance section.
 * @returns The item.
 *
 * @example
 * getInstanceItem(instanceRows).detail; // "Up 8s. Cold start, request 1"
 */
function getInstanceItem(instanceRows: Row[]): SummaryItem {
  const uptime = process.uptime();
  const isColdStart = instanceRows.some((row) => row.label === ROW_LABELS.startType && row.raw === "cold");
  const requestCount = instanceRows.find((row) => row.label === ROW_LABELS.requestCount)?.value ?? "";

  return {
    label: "Instance",
    value: INSTANCE_ID,
    detail: `Up ${formatDuration(uptime)}. ${isColdStart ? "Cold start" : "Warm start"}, request ${requestCount}`,
    facts: { instanceId: INSTANCE_ID, uptime },
    href: `#${toRowId("instance", ROW_LABELS.instanceId)}`,
  };
}

/**
 * Builds the "OS" item from the release file of the OS.
 *
 * @param osRows The rows of the OS section.
 * @returns The item with the name and the version of the OS, or with the platform name if the host has no release file.
 *
 * @example
 * getOsItem([{ label: "PRETTY_NAME", value: "Alpine Linux v3.22" }]).value; // "Alpine Linux v3.22"
 */
function getOsItem(osRows: Row[]): SummaryItem {
  // Linux has the name and the version in PRETTY_NAME. macOS has them in 2 rows.
  const name = osRows.find((row) => row.label === "PRETTY_NAME" || row.label === "ProductName")?.value;
  const version = osRows.find((row) => row.label === "ProductVersion")?.value;
  const label = [name, version].filter(Boolean).join(" ") || os.platform();

  return { label: "OS", value: label, detail: `${os.type()} ${os.release()}`, facts: { os: label }, href: "#os" };
}
