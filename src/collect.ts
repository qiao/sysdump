// The collectors: one function for each section of the page. src/linux.ts has the collectors of the Container and the Security sections.

import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { rm, statfs, writeFile } from "node:fs/promises";
import type { IncomingHttpHeaders } from "node:http";
import os from "node:os";
import { delimiter, join } from "node:path";
import { getHeapStatistics } from "node:v8";

import { SYSTEM_ROOT } from "./config.ts";
import { CGROUP_MEMORY_LIMIT_LABEL, canAccess, getContainer, getSecurity, hasSystemPath, readSystemFile } from "./linux.ts";
import { CLOCK_PROBE, CLOCK_SKEW_ROW, OUTBOUND_PROBE, getOutbound } from "./outbound.ts";
import { absentRow, bytesRow, durationRow, findNumber, type Row, type Section } from "./rows.ts";
import { hideSessionCookie } from "./sign-in.ts";
import { formatBytes, formatCount, parseFields, toErrorCode } from "./text.ts";

/** The space of the filesystem that holds a path. */
interface FilesystemSpace {
  /** The space that a user with no special rights can use. */
  freeBytes: number;
  totalBytes: number;
  /** The name of the filesystem type, such as `ext4`. */
  type: string;
}

/** The labels of the rows that the summary reads or links to. A label is the name of its row, so the collector and the summary must use the same text. */
export const ROW_LABELS = {
  instanceId: "Instance ID",
  startType: "Start type",
  requestCount: "Request count",
  memoryTotal: "Total",
  memoryLimit: "Memory limit",
  nodeVersion: "Node.js version",
};

/** The ID of this process. A platform that starts a second instance gives a different ID and a lower request count. */
export const INSTANCE_ID = randomBytes(6).toString("hex");

// The times of the life of this process in milliseconds, and the count of its requests.
const instance = { startedAt: Date.now() - process.uptime() * 1000, listeningAt: 0, firstRequestAt: 0, requestCount: 0 };

// The diagnostic report does not change while the process runs, and Node.js uses 10 ms to build it, so the server reads the report one time.
const GLIBC_VERSION = getLibc(process.report.getReport());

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

// The device files and the driver file that show a GPU on Linux.
const GPU_PATHS = ["/dev/nvidia0", "/dev/nvidiactl", "/proc/driver/nvidia/version", "/dev/dri/renderD128", "/dev/kfd"];

// The page shows which of these programs the PATH of the process has.
const BINARIES = ["sh", "bash", "git", "curl", "wget", "tar", "unzip", "openssl", "ssh", "python3", "python", "node", "npm", "pnpm", "yarn", "bun", "deno", "go", "ruby", "java", "gcc", "make", "docker", "ffmpeg", "nvidia-smi"];

/**
 * Collects each section of the page for one request, in the order of the page. The values are not redacted.
 *
 * @param headers The request headers.
 * @param requestNumber The position of the request in the requests of this instance. The first request has the number 1.
 * @returns The sections.
 *
 * @example
 * const sections = await collectSections(request.headers, 1);
 * sections[0]; // { id: "headers", title: "Headers", keyLabel: "Header", hasIdentifierLabels: true, rows: [{ label: "accept", value: "text/html" }, ...] }
 */
export async function collectSections(headers: IncomingHttpHeaders, requestNumber: number): Promise<Section[]> {
  const [osRows, filesystem, container, security, runtime, binaries] = await Promise.all([getOs(), getFilesystem(), getContainer(), getSecurity(), getRuntime(), getBinaries()]);

  return [
    { id: "headers", title: "Headers", keyLabel: "Header", rows: getHeaders(headers), hasIdentifierLabels: true },
    { id: "env", title: "Environment", keyLabel: "Variable", rows: toRows(process.env), hasIdentifierLabels: true },
    { id: "instance", title: "Instance", keyLabel: "Field", rows: getInstance(requestNumber), hasIdentifierLabels: false },
    { id: "cpu", title: "CPU", keyLabel: "CPU", rows: getCpus(), hasIdentifierLabels: true },
    { id: "memory", title: "Memory", keyLabel: "Measure", rows: getMemory(container), hasIdentifierLabels: false },
    { id: "filesystem", title: "Filesystem", keyLabel: "Path", rows: filesystem, hasIdentifierLabels: true },
    { id: "container", title: "Container", keyLabel: "Field", rows: container, hasIdentifierLabels: false },
    { id: "security", title: "Security", keyLabel: "Field", rows: security, hasIdentifierLabels: false },
    { id: "network", title: "Network", keyLabel: "Interface", rows: getNetwork(), hasIdentifierLabels: true },
    { id: "outbound", title: "Outbound network", keyLabel: "Field", rows: getOutbound(), hasIdentifierLabels: false, probePanel: OUTBOUND_PROBE },
    { id: "clock", title: "Clock", keyLabel: "Field", rows: [...getClock(), CLOCK_SKEW_ROW], hasIdentifierLabels: false, probePanel: CLOCK_PROBE },
    { id: "os", title: "OS", keyLabel: "Field", rows: osRows, hasIdentifierLabels: false },
    { id: "kernel", title: "Kernel", keyLabel: "Field", rows: getUname(), hasIdentifierLabels: false },
    { id: "process", title: "Process", keyLabel: "Field", rows: getProcess(), hasIdentifierLabels: false },
    { id: "runtime", title: "Runtime", keyLabel: "Field", rows: runtime, hasIdentifierLabels: false },
    { id: "versions", title: "Versions", keyLabel: "Component", rows: toRows(process.versions), hasIdentifierLabels: true },
    { id: "binaries", title: "Binaries", keyLabel: "Program", rows: binaries, hasIdentifierLabels: true },
  ];
}

/**
 * Counts one request of this instance, and records the time of the first request for the "First request" row.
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
    { label: ROW_LABELS.instanceId, value: INSTANCE_ID },
    { label: ROW_LABELS.startType, value: startType, raw: isColdStart ? "cold" : "warm" },
    { label: ROW_LABELS.requestCount, value: formatCount(requestNumber), raw: requestNumber, hint: "All routes and all clients, since the process start" },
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
    bytesRow(ROW_LABELS.memoryTotal, total),
    bytesRow("Free", free),
    { label: "Used", value: `${formatBytes(used)} (${((used / total) * 100).toFixed(1)}%, total minus free)`, raw: used, hint: `${formatCount(used)} bytes. The OS can release its file cache, so "Available memory" shows what the process can get` },
    hasLimit ? bytesRow(ROW_LABELS.memoryLimit, limit) : { label: ROW_LABELS.memoryLimit, value: "No limit: the process can use the total of the host", raw: null },
    bytesRow("Available memory", process.availableMemory()),
    bytesRow("Process RSS", usage.rss),
    bytesRow("Process heap used", usage.heapUsed),
    bytesRow("Process heap total", usage.heapTotal),
    bytesRow("Process external", usage.external),
    bytesRow("Process array buffers", usage.arrayBuffers),
  ];
}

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

  // The Filesystem section keeps each label as its JSON key, because the other labels are paths. This row is not a path, so it gets a key.
  const key = "rootMount";
  const mounts = await readSystemFile("/proc/mounts");

  if (mounts === undefined) {
    return { ...absentRow(label, "/proc/mounts exists only on Linux"), key };
  }

  // Each line has the device, the mount point, the type, and the options. The last line for "/" is the mount in use.
  const rootMount = mounts.split("\n").map((line) => line.split(" ")).findLast(([, mountPoint]) => mountPoint === "/");
  const type = rootMount?.[2] ?? "";
  const isReadOnly = rootMount?.[3]?.split(",").includes("ro") ?? false;

  return { label, key, value: `${isReadOnly ? "Read-only" : "Read-write"} (${type})`, raw: isReadOnly ? "ro" : "rw" };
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
    variable === undefined ? { label: "TZ variable", value: "Not set: the host default applies", raw: null } : { label: "TZ variable", value: variable },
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
    { label: ROW_LABELS.nodeVersion, value: process.version },
    { label: "Release line", value: process.release.lts ? `LTS ${process.release.lts}` : "Not an LTS release", raw: process.release.lts ?? null },
    { label: "Exec arguments", value: process.execArgv.join(" ") || "None", raw: process.execArgv },
    nodeOptions ? { label: "NODE_OPTIONS", value: nodeOptions } : { label: "NODE_OPTIONS", value: "Not set", raw: null },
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
