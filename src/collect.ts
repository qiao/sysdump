// The collectors: one function for each section of the page. Each collector gives rows, and each row has the text for the page and the value for the JSON output.

import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { access, readFile, rm, statfs, writeFile } from "node:fs/promises";
import type { IncomingHttpHeaders } from "node:http";
import os from "node:os";
import { delimiter, join } from "node:path";
import { getHeapStatistics } from "node:v8";

import { SYSTEM_ROOT } from "./config.ts";
import { CLOCK_PROBE, CLOCK_SKEW_ROW, OUTBOUND_PROBE, getOutbound } from "./outbound.ts";
import type { JsonValue } from "./respond.ts";
import { hideSessionCookie } from "./sign-in.ts";
import { formatBytes, formatCount, formatDuration, parseFields, toErrorCode } from "./text.ts";

/** A label and value pair that the page shows as one table row. */
export interface Row {
  label: string;
  /** The text that the page shows. */
  value: string;
  /** The key in the JSON output. The default comes from the label. */
  key?: string;
  /** The machine value for the JSON output, such as a byte count. The default is `value`. */
  raw?: JsonValue;
  /** The exact value with its unit. The page shows it when the pointer is on the value. */
  hint?: string;
  /** `true` if the host does not have the source of the value. `value` then gives the reason. */
  isAbsent?: boolean;
  /** The name of the probe result that fills the row. The row has no data until the reader runs the probe, so the JSON and the Markdown output leave it out. */
  probe?: string;
}

/** The on-demand action of a section. The page shows its button above the rows that the probe fills. */
export interface ProbePanel {
  /** The route that runs the probe and gives the JSON result. */
  route: string;
  /** The label of the button. */
  action: string;
  /** Says what the probe sends, and to which hosts. */
  description: string;
}

/** One section of the page, and one object of the JSON output. */
export interface Section {
  /** The element ID of the section on the page, and its key in the JSON output. */
  id: string;
  title: string;
  /** The heading of the label column. */
  keyLabel: string;
  rows: Row[];
  /** `true` if each label is an identifier, such as a variable name. The page then shows the rows in the monospace font, and the JSON output keeps each label as its key. */
  mono: boolean;
  probe?: ProbePanel;
}

/** The data of the page for one request. */
export interface Snapshot {
  /** The time of the collection, in ISO 8601 form. */
  collectedAt: string;
  /** `true` if the secret values of the sections show as `[redacted]`. */
  isRedacted: boolean;
  sections: Section[];
}

/** The ID of this process. A platform that starts a second instance gives a different ID and a lower request count. */
export const INSTANCE_ID = randomBytes(6).toString("hex");

// The times of the life of this process in milliseconds, and the count of its requests.
const instance = { startedAt: Date.now() - process.uptime() * 1000, listeningAt: 0, firstRequestAt: 0, requestCount: 0 };

// The label of the memory limit in the Container section. It names its source, because the Memory section has the "Memory limit" row.
const CGROUP_MEMORY_LIMIT_LABEL = "cgroup memory limit";

// The diagnostic report does not change while the process runs, and Node.js uses 10 ms to build it, so the server reads the report one time.
const GLIBC_VERSION = getLibc(process.report.getReport());

/**
 * Collects each section of the page for one request, in the order of the page. The values are not redacted.
 *
 * @param headers The request headers.
 * @param requestNumber The position of the request in the requests of this instance. The first request has the number 1.
 * @returns The sections.
 *
 * @example
 * const sections = await collectSections(request.headers, 1);
 * sections[0]; // { id: "headers", title: "Headers", keyLabel: "Header", mono: true, rows: [{ label: "accept", value: "text/html" }, ...] }
 */
export async function collectSections(headers: IncomingHttpHeaders, requestNumber: number): Promise<Section[]> {
  const [osRows, filesystem, container, security, runtime, binaries] = await Promise.all([getOs(), getFilesystem(), getContainer(), getSecurity(), getRuntime(), getBinaries()]);

  return [
    { id: "headers", title: "Headers", keyLabel: "Header", rows: getHeaders(headers), mono: true },
    { id: "env", title: "Environment", keyLabel: "Variable", rows: toRows(process.env), mono: true },
    { id: "instance", title: "Instance", keyLabel: "Field", rows: getInstance(requestNumber), mono: false },
    { id: "cpu", title: "CPU", keyLabel: "CPU", rows: getCpus(), mono: true },
    { id: "memory", title: "Memory", keyLabel: "Measure", rows: getMemory(container), mono: false },
    { id: "filesystem", title: "Filesystem", keyLabel: "Path", rows: filesystem, mono: true },
    { id: "container", title: "Container", keyLabel: "Field", rows: container, mono: false },
    { id: "security", title: "Security", keyLabel: "Field", rows: security, mono: false },
    { id: "network", title: "Network", keyLabel: "Interface", rows: getNetwork(), mono: true },
    { id: "outbound", title: "Outbound network", keyLabel: "Field", rows: getOutbound(), mono: false, probe: OUTBOUND_PROBE },
    { id: "clock", title: "Clock", keyLabel: "Field", rows: [...getClock(), CLOCK_SKEW_ROW], mono: false, probe: CLOCK_PROBE },
    { id: "os", title: "OS", keyLabel: "Field", rows: osRows, mono: false },
    { id: "kernel", title: "Kernel", keyLabel: "Field", rows: getUname(), mono: false },
    { id: "process", title: "Process", keyLabel: "Field", rows: getProcess(), mono: false },
    { id: "runtime", title: "Runtime", keyLabel: "Field", rows: runtime, mono: false },
    { id: "versions", title: "Versions", keyLabel: "Component", rows: toRows(process.versions), mono: true },
    { id: "binaries", title: "Binaries", keyLabel: "Program", rows: binaries, mono: true },
  ];
}

/**
 * Counts one request of this instance.
 *
 * @returns The position of the request in the requests of this instance. The first request has the number 1.
 *
 * @example
 * const requestNumber = countRequest(); // 1
 */
export function countRequest(): number {
  instance.requestCount += 1;
  instance.firstRequestAt ||= Date.now();

  return instance.requestCount;
}

/**
 * Records the time when the server opened its port, for the "Start duration" row.
 *
 * @returns Nothing.
 *
 * @example
 * server.listen(PORT, HOST, markListening);
 */
export function markListening(): void {
  instance.listeningAt = Date.now();
}

/**
 * Returns the rows of a section that hold data. A probe row has no data until the reader runs the probe in the page,
 * so the JSON output and the Markdown output leave it out.
 *
 * @param section The section.
 * @returns The rows with no probe row.
 *
 * @example
 * getDataRows(clockSection).some((row) => row.label === "Clock skew"); // false
 */
export function getDataRows(section: Section): Row[] {
  return section.rows.filter((row) => row.probe === undefined);
}

/**
 * Finds the machine value of a row, if the value is a number.
 *
 * @param rows The rows of one section.
 * @param label The label of the row.
 * @returns The number, or `undefined` if the section has no such row or the row has no number, such as a limit that does not apply.
 *
 * @example
 * findNumber(containerRows, "CPU quota"); // 0.5
 */
export function findNumber(rows: Row[], label: string): number | undefined {
  const raw = rows.find((row) => row.label === label)?.raw;

  return typeof raw === "number" ? raw : undefined;
}

/**
 * Builds a row for a value that the host cannot give. The JSON output gets `null`.
 *
 * @param label The label of the row.
 * @param reason The reason, which the page shows after "Not available: ".
 * @returns The row.
 *
 * @example
 * absentRow("Seccomp mode", "/proc/self/status exists only on Linux");
 */
function absentRow(label: string, reason: string): Row {
  return { label, value: `Not available: ${reason}`, isAbsent: true };
}

/**
 * Collects the request headers, with no session token.
 *
 * @param headers The request headers.
 * @returns One row for each header, in the order of the names.
 *
 * @example
 * getHeaders({ host: "localhost:3000", accept: "text/html" }); // [{ label: "accept", value: "text/html" }, { label: "host", value: "localhost:3000" }]
 */
function getHeaders(headers: IncomingHttpHeaders): Row[] {
  return Object.entries(headers)
    .map(([label, value = ""]) => ({ label, value: hideSessionCookie(Array.isArray(value) ? value.join(", ") : value) }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/**
 * Collects the model and the speed of each CPU.
 *
 * @returns One row for each CPU of the host.
 *
 * @example
 * getCpus(); // [{ label: "cpu0", value: "Example CPU at 2400 MHz" }, ...]
 */
function getCpus(): Row[] {
  return os.cpus().map((cpu, index) => ({ label: `cpu${index}`, value: `${cpu.model} at ${cpu.speed} MHz` }));
}

/**
 * Builds a row for a byte count. The page shows a binary unit, and the JSON output gets the exact count.
 *
 * @param label The label of the row.
 * @param bytes The byte count.
 * @returns The row.
 *
 * @example
 * bytesRow("Total", 17179869184); // { label: "Total", value: "16.00 GiB", raw: 17179869184, hint: "17,179,869,184 bytes" }
 */
function bytesRow(label: string, bytes: number): Row {
  return { label, value: formatBytes(bytes), raw: bytes, hint: `${formatCount(bytes)} bytes` };
}

/**
 * Builds a row for a duration. The page shows days, hours, minutes, and seconds, and the JSON output gets the seconds.
 *
 * @param label The label of the row.
 * @param seconds The duration in seconds.
 * @returns The row.
 *
 * @example
 * durationRow("Uptime", 3725.4); // { label: "Uptime", value: "1h 2m 5s", raw: 3725.4, hint: "3,725.4 seconds" }
 */
function durationRow(label: string, seconds: number): Row {
  return { label, value: formatDuration(seconds), raw: seconds, hint: `${formatCount(seconds)} seconds` };
}

/**
 * Reads a system file, such as a file in `/proc` or `/sys`. These files exist only on Linux.
 *
 * @param path The absolute path of the file.
 * @returns The content with no space at the ends, or `undefined` if the host does not have the file or the process cannot read it.
 *
 * @example
 * const status = await readSystemFile("/proc/self/status");
 */
async function readSystemFile(path: string): Promise<string | undefined> {
  try {
    return (await readFile(`${SYSTEM_ROOT}${path}`, "utf8")).trim();
  } catch {
    return undefined;
  }
}

/**
 * Examines if a system path exists. The function does not read the path, so it also works for a device file.
 *
 * @param path The absolute path.
 * @returns `true` if the path exists.
 *
 * @example
 * const isInDocker = await hasSystemPath("/.dockerenv");
 */
function hasSystemPath(path: string): Promise<boolean> {
  return canAccess(`${SYSTEM_ROOT}${path}`, constants.F_OK);
}

/**
 * Returns the content of the first of some system files that the process can read.
 *
 * @param paths The absolute paths, in the order of preference.
 * @returns The content of the first file, or `undefined` if the process can read none of them.
 *
 * @example
 * const cpuMax = await readFirstSystemFile(["/sys/fs/cgroup/app/cpu.max", "/sys/fs/cgroup/cpu.max"]);
 */
async function readFirstSystemFile(paths: string[]): Promise<string | undefined> {
  const contents = await Promise.all(paths.map(readSystemFile));

  return contents.find((content) => content !== undefined);
}

/**
 * Builds one row for each entry of a record of texts, in the order of the names.
 *
 * @param record The record, such as `process.env`.
 * @returns The rows. An entry with no value gives an empty text.
 *
 * @example
 * toRows({ PATH: "/usr/bin", HOME: "/home/node" }); // [{ label: "HOME", value: "/home/node" }, { label: "PATH", value: "/usr/bin" }]
 */
function toRows(record: Record<string, string | undefined>): Row[] {
  return Object.entries(record)
    .map(([label, value = ""]) => ({ label, value }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/**
 * Collects the identity and the lifecycle of this instance, so that instance reuse and scale-out show.
 * A platform that starts a second instance gives a different instance ID and a lower request count.
 *
 * @param requestNumber The position of the current request in the requests of this instance.
 * @returns The rows of the Instance section.
 *
 * @example
 * getInstance(1); // The "Start type" row says that the request is a cold start.
 */
function getInstance(requestNumber: number): Row[] {
  const isColdStart = requestNumber === 1;
  const startType = isColdStart ? "Cold: this request is the first request of the instance" : `Warm: this request is request ${formatCount(requestNumber)} of the instance`;
  const firstRequestMs = Math.round(instance.firstRequestAt - instance.startedAt);
  const listenMs = Math.round(instance.listeningAt - instance.startedAt);

  return [
    { label: "Instance ID", value: INSTANCE_ID },
    { label: "Start type", value: startType, raw: isColdStart ? "cold" : "warm" },
    { label: "Request count", value: formatCount(requestNumber), raw: requestNumber, hint: "All routes and all clients, since the process start" },
    { label: "Started at", value: new Date(instance.startedAt).toISOString() },
    durationRow("Uptime", process.uptime()),
    { label: "Start duration", value: `${formatCount(listenMs)} ms from the process start to the open port`, raw: listenMs },
    { label: "First request", value: `${formatCount(firstRequestMs)} ms after the process start`, raw: firstRequestMs },
    { label: "Hostname", value: os.hostname() },
  ];
}

/**
 * Collects the OS data: the platform, the release file of the distribution, the kernel, and the C library.
 *
 * @returns The rows of the OS section.
 *
 * @example
 * const rows = await getOs(); // The "PRETTY_NAME" row has the value "Alpine Linux v3.22" in the Docker image.
 */
async function getOs(): Promise<Row[]> {
  const osRelease = await readSystemFile("/etc/os-release");
  const releaseRows = osRelease ? parseOsRelease(osRelease) : await getMacOsRelease();

  const rows: Row[] = [
    { label: "Platform", value: os.platform() },
    ...releaseRows,
    { label: "Kernel", value: `${os.type()} ${os.release()}` },
    { label: "Kernel build", value: os.version() },
  ];

  if (GLIBC_VERSION) {
    rows.push({ label: "glibc runtime", value: GLIBC_VERSION });
  }

  return rows;
}

/**
 * Reads the pairs of an `os-release` file. The JSON output keeps each name of the file as its key.
 *
 * @param content The content of `/etc/os-release`.
 * @returns One row for each pair, with no quotation marks around the value.
 *
 * @example
 * parseOsRelease('PRETTY_NAME="Example Linux 1"'); // [{ label: "PRETTY_NAME", key: "PRETTY_NAME", value: "Example Linux 1" }]
 */
function parseOsRelease(content: string): Row[] {
  return parseFields(content, "=")
    .filter(([name]) => !name.startsWith("#"))
    .map(([name, value]) => ({ label: name, key: name, value: value.replace(/^"|"$/g, "") }));
}

/**
 * Reads the product name and the version of macOS from its version file.
 *
 * @returns One row for each pair of the file, or no row on a host that is not macOS.
 *
 * @example
 * const rows = await getMacOsRelease(); // [{ label: "ProductName", key: "ProductName", value: "macOS" }, ...]
 */
async function getMacOsRelease(): Promise<Row[]> {
  const plist = await readSystemFile("/System/Library/CoreServices/SystemVersion.plist");

  if (!plist) {
    return [];
  }

  const pairs = [...plist.matchAll(/<key>(\w+)<\/key>\s*<string>([^<]*)<\/string>/g)];

  return pairs.map(([, name = "", value = ""]) => ({ label: name, key: name, value }));
}

/**
 * Reads the version of glibc from the diagnostic report of Node.js.
 *
 * @param report The result of `process.report.getReport()`.
 * @returns The version, or `undefined` on a host with a different C library, such as musl or macOS.
 *
 * @example
 * getLibc(process.report.getReport()); // "2.41"
 */
function getLibc(report: object): string | undefined {
  const header = "header" in report ? report.header : undefined;
  const hasLibc = typeof header === "object" && header !== null && "glibcVersionRuntime" in header;

  if (!hasLibc || typeof header.glibcVersionRuntime !== "string") {
    return undefined;
  }

  return header.glibcVersionRuntime;
}

/**
 * Collects the kernel and host data that `uname` shows, the load, and the directories of the user.
 *
 * @returns The rows of the Kernel section.
 *
 * @example
 * const rows = getUname(); // The "Machine" row has the value "arm64" on an ARM host.
 */
function getUname(): Row[] {
  return [
    { label: "Kernel name", value: os.type() },
    { label: "Hostname", value: os.hostname() },
    { label: "Kernel release", value: os.release() },
    { label: "Kernel version", value: os.version() },
    { label: "Machine", value: os.machine() },
    { label: "Platform", value: os.platform() },
    { label: "Architecture", value: os.arch() },
    { label: "Endianness", value: os.endianness() },
    durationRow("Uptime", os.uptime()),
    { label: "Load average (1, 5, 15 min)", key: "loadAverage", value: os.loadavg().map((load) => load.toFixed(2)).join(", "), raw: os.loadavg() },
    { label: "Home directory", value: os.homedir() },
    { label: "Temp directory", value: os.tmpdir() },
  ];
}

/**
 * Collects the memory of the host and of the process. The "Memory limit" row is the smallest limit that applies to the process,
 * so that the page gives one answer to the question "how much memory can the process use".
 *
 * @param containerRows The rows of the Container section, which hold the memory limit of the cgroup.
 * @returns The rows of the Memory section.
 *
 * @example
 * getMemory(await getContainer()); // The "Memory limit" row has the raw value 536870912 in a container with a limit of 512 MiB.
 */
function getMemory(containerRows: Row[]): Row[] {
  const cgroupLimit = findNumber(containerRows, CGROUP_MEMORY_LIMIT_LABEL);
  const total = os.totalmem();
  const free = os.freemem();
  const usage = process.memoryUsage();
  const used = total - free;

  // Without a limit, constrainedMemory() returns 0 or a value near 2^64, so only a value below the host total is a real limit.
  const limits = [process.constrainedMemory(), cgroupLimit].filter((value): value is number => value !== undefined && value > 0 && value < total);
  const hasLimit = limits.length > 0;
  const limit = Math.min(...limits);

  return [
    bytesRow("Total", total),
    bytesRow("Free", free),
    { label: "Used", value: `${formatBytes(used)} (${((used / total) * 100).toFixed(1)}%, total minus free)`, raw: used, hint: `${formatCount(used)} bytes. The OS can release its file cache, so "Available memory" shows what the process can get` },
    hasLimit ? bytesRow("Memory limit", limit) : { label: "Memory limit", value: "No limit: the process can use the total of the host", raw: null },
    bytesRow("Available memory", process.availableMemory()),
    bytesRow("Process RSS", usage.rss),
    bytesRow("Process heap used", usage.heapUsed),
    bytesRow("Process heap total", usage.heapTotal),
    bytesRow("Process external", usage.external),
    bytesRow("Process array buffers", usage.arrayBuffers),
  ];
}

/** The space of the filesystem that holds a path. */
interface FilesystemSpace {
  /** The space that a user with no special rights can use. */
  freeBytes: number;
  totalBytes: number;
  /** The name of the filesystem type, such as `ext4`. */
  type: string;
}

// The names of the filesystem types that `statfs` returns as a number.
const FILESYSTEM_TYPES: ReadonlyMap<number, string> = new Map([
  [0x1a, "apfs"],
  [0x6969, "nfs"],
  [0x9fa0, "proc"],
  [0xef53, "ext4"],
  [0x01021994, "tmpfs"],
  [0x2fc12fc1, "zfs"],
  [0x58465342, "xfs"],
  [0x65735546, "fuse"],
  [0x73717368, "squashfs"],
  [0x794c7630, "overlayfs"],
  [0x9123683e, "btrfs"],
]);

/**
 * Collects the filesystem data: the mount mode of the root, and for each path the result of a test write and the free space.
 *
 * @returns The rows of the Filesystem section.
 *
 * @example
 * const rows = await getFilesystem();
 */
async function getFilesystem(): Promise<Row[]> {
  const paths = [...new Set(["/", "/tmp", os.tmpdir(), process.cwd(), os.homedir()])];
  const [rootMount, ...pathRows] = await Promise.all([getRootMount(), ...paths.map(examinePath)]);

  return [rootMount, ...pathRows];
}

/**
 * Reads the mount mode of the root filesystem from `/proc/mounts`.
 * A test write is not sufficient for this fact, because a write to `/` also fails when the user is not root.
 *
 * @returns The "Root mount" row.
 *
 * @example
 * const row = await getRootMount(); // { label: "Root mount", value: "Read-only (overlay)", raw: "ro" }
 */
async function getRootMount(): Promise<Row> {
  const label = "Root mount";
  const mounts = await readSystemFile("/proc/mounts");

  if (mounts === undefined) {
    return { ...absentRow(label, "/proc/mounts exists only on Linux"), key: "rootMount" };
  }

  // Each line has the device, the mount point, the type, and the options. The last line for "/" is the mount in use.
  const rootMount = mounts.split("\n").map((line) => line.split(" ")).findLast(([, mountPoint]) => mountPoint === "/");
  const type = rootMount?.[2] ?? "";
  const isReadOnly = rootMount?.[3]?.split(",").includes("ro") ?? false;

  return { label, key: "rootMount", value: `${isReadOnly ? "Read-only" : "Read-write"} (${type})`, raw: isReadOnly ? "ro" : "rw" };
}

/**
 * Examines one path: writes a small file and deletes it, and reads the free space.
 *
 * @param path The directory to examine.
 * @returns The row of the path.
 *
 * @example
 * const row = await examinePath("/tmp"); // value: "Writable. 12.30 GiB free of 64.00 GiB (tmpfs)"
 */
async function examinePath(path: string): Promise<Row> {
  const [writeError, space] = await Promise.all([testWrite(path), readSpace(path)]);
  const writeText = writeError ? `Not writable (${writeError})` : "Writable";
  const spaceText = space ? `${formatBytes(space.freeBytes)} free of ${formatBytes(space.totalBytes)} (${space.type})` : "Cannot read the free space";

  return {
    label: path,
    value: `${writeText}. ${spaceText}`,
    raw: { isWritable: writeError === undefined, writeError: writeError ?? null, freeBytes: space?.freeBytes ?? null, totalBytes: space?.totalBytes ?? null, type: space?.type ?? null },
    hint: "A test write of 7 bytes, which the server deletes, gives the write result",
  };
}

/**
 * Writes a small file in a directory and deletes it. The name is random, so that 2 requests at the same time do not use the same file.
 *
 * @param directory The directory.
 * @returns The error code if the write failed, such as `EROFS` or `EACCES`, or `undefined` if the write passed.
 *
 * @example
 * const error = await testWrite("/tmp"); // undefined
 */
async function testWrite(directory: string): Promise<string | undefined> {
  const file = join(directory, `.sysdump-write-test-${randomBytes(6).toString("hex")}`);

  try {
    // The "wx" flag fails if the file exists, so the test cannot replace a file of the host.
    await writeFile(file, "sysdump", { flag: "wx" });
    await rm(file);

    return undefined;
  } catch (error) {
    return toErrorCode(error);
  }
}

/**
 * Reads the free space and the type of the filesystem that holds a path.
 *
 * @param path The path.
 * @returns The space that a user with no special rights can use, the total space, and the type, or `undefined` if the call failed.
 *
 * @example
 * const space = await readSpace("/tmp"); // { freeBytes: 13207024435, totalBytes: 68719476736, type: "tmpfs" }
 */
async function readSpace(path: string): Promise<FilesystemSpace | undefined> {
  try {
    const stats = await statfs(path);
    const type = FILESYSTEM_TYPES.get(stats.type) ?? `type 0x${stats.type.toString(16)}`;

    return { freeBytes: stats.bavail * stats.bsize, totalBytes: stats.blocks * stats.bsize, type };
  } catch {
    return undefined;
  }
}

const CGROUP_ROOT = "/sys/fs/cgroup";

// A cgroup v1 file with no limit holds a number near 2^63, so a larger value than this number is not a real limit.
const MAX_REAL_LIMIT_BYTES = 2 ** 60;

// The file of each cgroup value below the cgroup directory. cgroup v2 has the CPU quota in `cpu.max`, and cgroup v1 has it in 2 files.
const CGROUP_V2_FILES = { memoryLimit: "memory.max", memoryUsage: "memory.current", swapLimit: "memory.swap.max", processLimit: "pids.max" };
const CGROUP_V1_FILES = {
  memoryLimit: "memory/memory.limit_in_bytes",
  memoryUsage: "memory/memory.usage_in_bytes",
  swapLimit: "memory/memory.memsw.limit_in_bytes",
  processLimit: "pids/pids.max",
};

/**
 * Collects the container data: the container marker, the cgroup limits, and the hypervisor hint.
 *
 * @returns The rows of the Container section.
 *
 * @example
 * const rows = await getContainer();
 */
async function getContainer(): Promise<Row[]> {
  const [runtime, cgroupRows, hypervisor, init, commandLine] = await Promise.all([
    getContainerRuntime(),
    getCgroupRows(),
    getHypervisor(),
    readSystemFile("/proc/1/comm"),
    readSystemFile("/proc/cmdline"),
  ]);

  return [
    runtime,
    ...cgroupRows,
    hypervisor,
    init === undefined ? absentRow("PID 1", "/proc/1/comm exists only on Linux") : { label: "PID 1", key: "pid1", value: init },
    commandLine === undefined ? absentRow("Kernel command line", "/proc/cmdline exists only on Linux") : { label: "Kernel command line", value: commandLine },
  ];
}

/**
 * Finds the container runtime from its marker file or its environment variable.
 *
 * @returns The "Container runtime" row.
 *
 * @example
 * const row = await getContainerRuntime(); // { label: "Container runtime", value: "Docker (/.dockerenv exists)", raw: "docker" }
 */
async function getContainerRuntime(): Promise<Row> {
  const label = "Container runtime";
  const [hasDockerFile, hasPodmanFile] = await Promise.all([hasSystemPath("/.dockerenv"), hasSystemPath("/run/.containerenv")]);

  if (hasDockerFile) {
    return { label, value: "Docker (/.dockerenv exists)", raw: "docker" };
  }

  if (hasPodmanFile) {
    return { label, value: "Podman (/run/.containerenv exists)", raw: "podman" };
  }

  if (process.env.KUBERNETES_SERVICE_HOST) {
    return { label, value: "Kubernetes (KUBERNETES_SERVICE_HOST is set)", raw: "kubernetes" };
  }

  return { label, value: "Not found: no container marker file and no Kubernetes variable", raw: null };
}

/**
 * Collects the cgroup version and the limits of the cgroup of this process.
 *
 * @returns The cgroup rows. On a host with no cgroup, each row says that the source is not available.
 *
 * @example
 * const rows = await getCgroupRows(); // The "CPU quota" row has the raw value 0.5 for "50000 100000" in cpu.max.
 */
async function getCgroupRows(): Promise<Row[]> {
  const membership = await readSystemFile("/proc/self/cgroup");

  if (membership === undefined) {
    const reason = "/proc/self/cgroup exists only on Linux";

    return ["cgroup version", "cgroup path", "CPU quota", CGROUP_MEMORY_LIMIT_LABEL, "Memory in use", "Swap limit", "Process limit"].map((label) => absentRow(label, reason));
  }

  // cgroup v2 has one line that starts with "0::". cgroup v1 has one line for each controller.
  const unifiedPath = membership.split("\n").find((line) => line.startsWith("0::"))?.slice(3);
  const isV2 = unifiedPath !== undefined && (await hasSystemPath(`${CGROUP_ROOT}/cgroup.controllers`));
  const files = isV2 ? CGROUP_V2_FILES : CGROUP_V1_FILES;

  // Without a cgroup namespace, the files of the process are in the directory of its cgroup path, so that directory comes first.
  const directories = isV2 ? [`${CGROUP_ROOT}${unifiedPath === "/" ? "" : unifiedPath}`, CGROUP_ROOT] : [CGROUP_ROOT];
  const read = (file: string) => readFirstSystemFile(directories.map((directory) => `${directory}/${file}`));

  const [cpuQuota, memoryLimit, memoryUsage, swapLimit, processLimit] = await Promise.all([
    isV2 ? read("cpu.max").then((content) => content?.split(" ")) : readV1CpuQuota(),
    read(files.memoryLimit),
    read(files.memoryUsage),
    read(files.swapLimit),
    read(files.processLimit),
  ]);

  return [
    { label: "cgroup version", value: isV2 ? "2" : "1", raw: isV2 ? 2 : 1 },
    { label: "cgroup path", value: isV2 ? unifiedPath : membership.replaceAll("\n", "; ") },
    cpuQuotaRow(cpuQuota),
    cgroupBytesRow(CGROUP_MEMORY_LIMIT_LABEL, memoryLimit),
    cgroupBytesRow("Memory in use", memoryUsage),
    cgroupBytesRow("Swap limit", swapLimit),
    cgroupCountRow("Process limit", processLimit),
  ];
}

/**
 * Reads the CPU quota and the period of cgroup v1.
 *
 * @returns The quota and the period in microseconds as text, or `undefined` if the process cannot read the files.
 *
 * @example
 * const quota = await readV1CpuQuota(); // ["50000", "100000"]
 */
async function readV1CpuQuota(): Promise<string[] | undefined> {
  const [quota, period] = await Promise.all([readSystemFile(`${CGROUP_ROOT}/cpu/cpu.cfs_quota_us`), readSystemFile(`${CGROUP_ROOT}/cpu/cpu.cfs_period_us`)]);

  if (quota === undefined || period === undefined) {
    return undefined;
  }

  return [quota, period];
}

/**
 * Builds the "CPU quota" row from the quota and the period of the cgroup.
 *
 * @param fields The quota and the period in microseconds. The quota is `max` (cgroup v2) or `-1` (cgroup v1) when no limit applies.
 * @returns The row. The raw value is the count of CPUs that the process can use, or `null` for no limit.
 *
 * @example
 * cpuQuotaRow(["50000", "100000"]); // value: "0.50 CPU (50,000 of each 100,000 microseconds)", raw: 0.5
 */
function cpuQuotaRow(fields: string[] | undefined): Row {
  const label = "CPU quota";

  if (!fields) {
    return absentRow(label, "the cgroup of this process has no CPU quota file");
  }

  const [quota = "", period = ""] = fields;
  const hasNoLimit = quota === "max" || Number(quota) <= 0;

  if (hasNoLimit) {
    return { label, value: "No limit", raw: null };
  }

  const cpus = Number(quota) / Number(period);

  return { label, value: `${cpus.toFixed(2)} CPU (${formatCount(Number(quota))} of each ${formatCount(Number(period))} microseconds)`, raw: cpus };
}

/**
 * Builds a row for a cgroup file that holds a byte count or `max`.
 *
 * @param label The label of the row.
 * @param content The content of the file, or `undefined` if the process cannot read the file.
 * @returns The row. The raw value is the byte count, or `null` for no limit.
 *
 * @example
 * cgroupBytesRow("Memory limit", "268435456"); // value: "256.00 MiB", raw: 268435456
 */
function cgroupBytesRow(label: string, content: string | undefined): Row {
  if (content === undefined) {
    return absentRow(label, "the cgroup of this process has no file for this value");
  }

  const hasNoLimit = content === "max" || Number(content) > MAX_REAL_LIMIT_BYTES;

  if (hasNoLimit) {
    return { label, value: "No limit", raw: null };
  }

  return bytesRow(label, Number(content));
}

/**
 * Builds a row for a cgroup file that holds a count or `max`.
 *
 * @param label The label of the row.
 * @param content The content of the file, or `undefined` if the process cannot read the file.
 * @returns The row. The raw value is the count, or `null` for no limit.
 *
 * @example
 * cgroupCountRow("Process limit", "1024"); // value: "1,024", raw: 1024
 */
function cgroupCountRow(label: string, content: string | undefined): Row {
  if (content === undefined) {
    return absentRow(label, "the cgroup of this process has no file for this value");
  }

  if (content === "max") {
    return { label, value: "No limit", raw: null };
  }

  return { label, value: formatCount(Number(content)), raw: Number(content) };
}

// gVisor reports this fixed build text in /proc/version for each sandbox.
const GVISOR_VERSION_TEXT = "Sun Jan 10 15:06:54 PST 2016";

/**
 * Finds a hint of the hypervisor or the sandbox that runs the host. The result is a hint, because a platform can hide each marker.
 *
 * @returns The "Hypervisor hint" row.
 *
 * @example
 * const row = await getHypervisor(); // value: "Firecracker or a different microVM (the kernel command line has virtio_mmio devices)"
 */
async function getHypervisor(): Promise<Row> {
  const label = "Hypervisor hint";
  const [version, commandLine, vendor, product, xenType, cpuInfo] = await Promise.all(
    ["/proc/version", "/proc/cmdline", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/product_name", "/sys/hypervisor/type", "/proc/cpuinfo"].map(readSystemFile),
  );

  if (version === undefined) {
    return absentRow(label, "/proc/version exists only on Linux");
  }

  if (version.includes(GVISOR_VERSION_TEXT)) {
    return { label, value: "gVisor (/proc/version has the fixed build text of gVisor)", raw: "gvisor" };
  }

  if (commandLine?.includes("virtio_mmio.device=")) {
    return { label, value: "Firecracker or a different microVM (the kernel command line has virtio_mmio devices)", raw: "firecracker" };
  }

  if (vendor !== undefined || product !== undefined) {
    const name = [vendor, product].filter(Boolean).join(" ");

    return { label, value: `${name} (from /sys/class/dmi/id)`, raw: name };
  }

  if (xenType !== undefined) {
    return { label, value: `${xenType} (from /sys/hypervisor/type)`, raw: xenType };
  }

  // The x86 kernel sets this CPU flag in a virtual machine. An ARM kernel has no such flag.
  const hasHypervisorFlag = cpuInfo !== undefined && /^flags\s*:.*\bhypervisor\b/m.test(cpuInfo);

  if (hasHypervisorFlag) {
    return { label, value: "A virtual machine of an unknown type (the CPU has the hypervisor flag)", raw: "unknown" };
  }

  return { label, value: "Not found: /proc and /sys have no hypervisor marker", raw: null };
}

// The Linux capabilities, in the order of their bit numbers.
const CAPABILITIES = [
  "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE",
  "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE",
  "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE",
  "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
  "CHECKPOINT_RESTORE",
];

const SECCOMP_MODES: ReadonlyMap<string, string> = new Map([
  ["0", "Off"],
  ["1", "Strict"],
  ["2", "Filter"],
]);

/**
 * Collects the security context of the process: the user, seccomp, and the capabilities.
 *
 * @returns The rows of the Security section.
 *
 * @example
 * const rows = await getSecurity();
 */
async function getSecurity(): Promise<Row[]> {
  const [status, lsmLabel] = await Promise.all([readSystemFile("/proc/self/status"), readSystemFile("/proc/self/attr/current")]);
  const fields = new Map(parseFields(status ?? "", ":"));
  const reason = "/proc/self/status exists only on Linux";
  const seccomp = fields.get("Seccomp");
  const noNewPrivileges = fields.get("NoNewPrivs");

  // getuid and the other functions do not exist on Windows.
  const userId = process.getuid?.();
  const groupId = process.getgid?.();
  const groups = process.getgroups?.();

  return [
    userId === undefined ? absentRow("User ID", "this platform has no user ID") : { label: "User ID", value: `${userId}${userId === 0 ? " (root)" : ""}`, raw: userId },
    groupId === undefined ? absentRow("Group ID", "this platform has no group ID") : { label: "Group ID", value: String(groupId), raw: groupId },
    groups === undefined ? absentRow("Supplementary groups", "this platform has no group IDs") : { label: "Supplementary groups", value: groups.join(", ") || "None", raw: groups },
    seccomp === undefined ? absentRow("Seccomp mode", reason) : { label: "Seccomp mode", value: `${SECCOMP_MODES.get(seccomp) ?? "Unknown"} (mode ${seccomp})`, raw: Number(seccomp) },
    noNewPrivileges === undefined ? absentRow("No new privileges", reason) : { label: "No new privileges", value: noNewPrivileges === "1" ? "On" : "Off", raw: noNewPrivileges === "1" },
    capabilityRow("Effective capabilities", fields.get("CapEff"), reason),
    capabilityRow("Permitted capabilities", fields.get("CapPrm"), reason),
    capabilityRow("Bounding capabilities", fields.get("CapBnd"), reason),
    lsmLabel === undefined ? absentRow("Security module label", "/proc/self/attr/current exists only on Linux") : { label: "Security module label", value: lsmLabel.replaceAll("\0", "") },
  ];
}

/**
 * Builds a row for a capability set. The kernel gives the set as a hexadecimal bit mask.
 *
 * @param label The label of the row.
 * @param mask The bit mask from `/proc/self/status`, or `undefined` if the host does not have the file.
 * @param reason The reason that the page shows when the mask is absent.
 * @returns The row. The raw value is the list of the capability names.
 *
 * @example
 * capabilityRow("Effective capabilities", "0000000000000401", "..."); // value: "2: CHOWN, NET_BIND_SERVICE", raw: ["CHOWN", "NET_BIND_SERVICE"]
 */
function capabilityRow(label: string, mask: string | undefined, reason: string): Row {
  if (mask === undefined) {
    return absentRow(label, reason);
  }

  const bits = BigInt(`0x${mask}`);
  const names = CAPABILITIES.filter((_name, index) => (bits >> BigInt(index)) & 1n);
  const hint = `Bit mask 0x${mask}`;

  if (names.length === 0) {
    return { label, value: "None", raw: names, hint };
  }

  return { label, value: `${names.length}: ${names.join(", ")}`, raw: names, hint };
}

/**
 * Collects the addresses of each network interface.
 *
 * @returns One row for each address. The label is the name of the interface, so a name can repeat.
 *
 * @example
 * getNetwork(); // [{ label: "lo", value: "IPv4 127.0.0.1/8 mac 00:00:00:00:00:00 internal" }, ...]
 */
function getNetwork(): Row[] {
  return Object.entries(os.networkInterfaces()).flatMap(([name, addresses = []]) =>
    addresses.map((address) => ({
      label: name,
      value: `${address.family} ${address.cidr ?? address.address} mac ${address.mac}${address.internal ? " internal" : ""}`,
    })),
  );
}

/**
 * Collects the clock data of the host. The clock skew needs a request to a different host, so a probe measures it on demand.
 *
 * @returns The rows of the Clock section.
 *
 * @example
 * const rows = getClock(); // The "UTC offset" row has the raw value 60 for "+01:00".
 */
function getClock(): Row[] {
  const now = new Date();
  const offsetMinutes = -now.getTimezoneOffset();
  const sign = offsetMinutes < 0 ? "-" : "+";
  const hours = String(Math.floor(Math.abs(offsetMinutes) / 60)).padStart(2, "0");
  const minutes = String(Math.abs(offsetMinutes) % 60).padStart(2, "0");
  const variable = process.env.TZ;

  return [
    { label: "Time zone", value: Intl.DateTimeFormat().resolvedOptions().timeZone },
    { label: "UTC offset", value: `${sign}${hours}:${minutes}`, raw: offsetMinutes, hint: `${offsetMinutes} minutes` },
    { label: "UTC time", value: now.toISOString() },
    { label: "Local time", value: now.toString() },
    variable === undefined ? { label: "TZ variable", key: "tzVariable", value: "Not set: the host default applies", raw: null } : { label: "TZ variable", key: "tzVariable", value: variable },
  ];
}

/**
 * Collects the data of this process: the IDs, the user, the arguments, and the resource use.
 *
 * @returns The rows of the Process section.
 *
 * @example
 * const rows = getProcess(); // The "PID" row has the raw value 1 in a container.
 */
function getProcess(): Row[] {
  const user = readUserInfo();
  const noUserReason = "the user ID has no entry in the user database";
  const resources = process.resourceUsage();

  return [
    { label: "PID", value: String(process.pid), raw: process.pid },
    { label: "Parent PID", value: String(process.ppid), raw: process.ppid },
    user ? { label: "User", value: `${user.username} (uid ${user.uid}, gid ${user.gid})` } : absentRow("User", noUserReason),
    user ? { label: "Shell", value: user.shell ?? "none" } : absentRow("Shell", noUserReason),
    { label: "Working directory", value: process.cwd() },
    { label: "Executable", value: process.execPath },
    { label: "Arguments", value: process.argv.join(" "), raw: process.argv },
    durationRow("Process uptime", process.uptime()),
    { label: "Process title", value: process.title },
    { label: "User CPU time", value: `${(resources.userCPUTime / 1000).toFixed(1)} ms`, raw: resources.userCPUTime / 1000 },
    { label: "System CPU time", value: `${(resources.systemCPUTime / 1000).toFixed(1)} ms`, raw: resources.systemCPUTime / 1000 },
    bytesRow("Max RSS", resources.maxRSS * 1024),
    { label: "Voluntary context switches", value: formatCount(resources.voluntaryContextSwitches), raw: resources.voluntaryContextSwitches },
    { label: "Involuntary context switches", value: formatCount(resources.involuntaryContextSwitches), raw: resources.involuntaryContextSwitches },
  ];
}

/**
 * Reads the user of the process from the user database of the host.
 *
 * @returns The user, or `undefined` if the user ID has no entry. A container that runs with an arbitrary user ID, such as `docker run --user 12345`, has no entry.
 *
 * @example
 * readUserInfo()?.username; // "node"
 */
function readUserInfo() {
  try {
    return os.userInfo();
  } catch {
    return undefined;
  }
}

// The device files and the driver file that show a GPU on Linux.
const GPU_PATHS = ["/dev/nvidia0", "/dev/nvidiactl", "/proc/driver/nvidia/version", "/dev/dri/renderD128", "/dev/kfd"];

/**
 * Collects the runtime data of Node.js: the flags, the features, the heap limit, and the GPU.
 *
 * @returns The rows of the Runtime section.
 *
 * @example
 * const rows = await getRuntime();
 */
async function getRuntime(): Promise<Row[]> {
  const features = Object.entries(process.features).filter(([, value]) => Boolean(value)).map(([name, value]) => (value === true ? name : `${name}=${String(value)}`));
  const nodeOptions = process.env.NODE_OPTIONS;
  const threadPoolSize = process.env.UV_THREADPOOL_SIZE;

  return [
    { label: "Node.js version", value: process.version },
    { label: "Release line", value: process.release.lts ? `LTS ${process.release.lts}` : "Not an LTS release", raw: process.release.lts ?? null },
    { label: "Exec arguments", value: process.execArgv.join(" ") || "None", raw: process.execArgv },
    nodeOptions ? { label: "NODE_OPTIONS", key: "nodeOptions", value: nodeOptions } : { label: "NODE_OPTIONS", key: "nodeOptions", value: "Not set", raw: null },
    { label: "Features", value: features.join(", "), raw: features },
    bytesRow("V8 heap limit", getHeapStatistics().heap_size_limit),
    { label: "Thread pool size", value: threadPoolSize ?? "4 (the default, UV_THREADPOOL_SIZE is not set)", raw: Number(threadPoolSize ?? 4) },
    { label: "Available parallelism", value: String(os.availableParallelism()), raw: os.availableParallelism() },
    await getGpu(),
  ];
}

/**
 * Examines if the host has a GPU. The check reads only the names of Linux device files and starts no process.
 *
 * @returns The "GPU" row. The raw value is the list of the paths that exist.
 *
 * @example
 * const row = await getGpu(); // value: "Found: /dev/nvidia0, /dev/nvidiactl"
 */
async function getGpu(): Promise<Row> {
  const label = "GPU";

  if (os.platform() !== "linux" && !SYSTEM_ROOT) {
    return absentRow(label, "the check reads Linux device files");
  }

  const exists = await Promise.all(GPU_PATHS.map(hasSystemPath));
  const found = GPU_PATHS.filter((_path, index) => exists[index]);

  if (found.length === 0) {
    return { label, value: "Not found: no NVIDIA, DRI, or AMD device file exists", raw: [] };
  }

  return { label, value: `Found: ${found.join(", ")}`, raw: found };
}

// The page shows which of these programs the PATH of the process has.
const BINARIES = ["sh", "bash", "git", "curl", "wget", "tar", "unzip", "openssl", "ssh", "python3", "python", "node", "npm", "pnpm", "yarn", "bun", "deno", "go", "ruby", "java", "gcc", "make", "docker", "ffmpeg", "nvidia-smi"];

/**
 * Finds each program of `BINARIES` in the PATH directories. The function starts no process.
 *
 * @returns One row for each program, with its path or the text that the PATH does not have it.
 *
 * @example
 * const rows = await getBinaries(); // { label: "git", value: "/usr/bin/git" }
 */
async function getBinaries(): Promise<Row[]> {
  const directories = (process.env.PATH ?? "").split(delimiter).filter(Boolean);

  return Promise.all(
    BINARIES.map(async (name) => {
      const candidates = directories.map((directory) => join(directory, name));
      const isExecutable = await Promise.all(candidates.map((candidate) => canAccess(candidate, constants.X_OK)));
      const path = candidates.find((_candidate, index) => isExecutable[index]);

      return path ? { label: name, value: path } : { label: name, value: "Not found in PATH", raw: null };
    }),
  );
}

/**
 * Examines if the process has a permission for a path.
 *
 * @param path The path.
 * @param mode The permission, such as `constants.X_OK` for the execute permission, or `constants.F_OK` to examine only if the path exists.
 * @returns `true` if the path exists and the process has the permission.
 *
 * @example
 * await canAccess("/usr/bin/git", constants.X_OK); // true
 */
async function canAccess(path: string, mode: number): Promise<boolean> {
  try {
    await access(path, mode);

    return true;
  } catch {
    return false;
  }
}
