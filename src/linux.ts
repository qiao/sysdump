// The Linux system files in /proc and /sys: the readers, and the collectors of the Container and the Security sections.
// On macOS and on a platform that hides a file, each value that needs the file says that it is not available.

import { constants } from "node:fs";
import { access, readFile } from "node:fs/promises";

import { SYSTEM_ROOT } from "./config.ts";
import { absentRow, bytesRow, type Row } from "./rows.ts";
import { formatCount, parseFields } from "./text.ts";

/** The label of the CPU quota row, which the summary reads. */
export const CPU_QUOTA_LABEL = "CPU quota";

/** The label of the memory limit in the Container section. It names its source, because the Memory section has the "Memory limit" row. */
export const CGROUP_MEMORY_LIMIT_LABEL = "cgroup memory limit";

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

// gVisor reports this fixed build text in /proc/version for each sandbox.
const GVISOR_VERSION_TEXT = "Sun Jan 10 15:06:54 PST 2016";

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
 * Collects the container data: the container marker, the cgroup limits, and the hypervisor hint.
 *
 * @returns The rows of the Container section.
 *
 * @example
 * const rows = await getContainer();
 */
export async function getContainer(): Promise<Row[]> {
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
    init === undefined ? absentRow("PID 1", "/proc/1/comm exists only on Linux") : { label: "PID 1", value: init },
    commandLine === undefined ? absentRow("Kernel command line", "/proc/cmdline exists only on Linux") : { label: "Kernel command line", value: commandLine },
  ];
}

/**
 * Collects the security context of the process: the user, seccomp, and the capabilities.
 *
 * @returns The rows of the Security section.
 *
 * @example
 * const rows = await getSecurity();
 */
export async function getSecurity(): Promise<Row[]> {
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
 * Reads a system file, such as a file in `/proc` or `/sys`. These files exist only on Linux.
 *
 * @param path The absolute path of the file.
 * @returns The content with no space at the ends, or `undefined` if the host does not have the file or the process cannot read it.
 *
 * @example
 * const status = await readSystemFile("/proc/self/status");
 */
export async function readSystemFile(path: string): Promise<string | undefined> {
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
export function hasSystemPath(path: string): Promise<boolean> {
  return canAccess(`${SYSTEM_ROOT}${path}`, constants.F_OK);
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
export async function canAccess(path: string, mode: number): Promise<boolean> {
  try {
    await access(path, mode);

    return true;
  } catch {
    return false;
  }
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

    return ["cgroup version", "cgroup path", CPU_QUOTA_LABEL, CGROUP_MEMORY_LIMIT_LABEL, "Memory in use", "Swap limit", "Process limit"].map((label) => absentRow(label, reason));
  }

  // cgroup v2 has one line that starts with "0::". cgroup v1 has one line for each controller.
  const unifiedPath = membership.split("\n").find((line) => line.startsWith("0::"))?.slice(3);
  const isV2 = unifiedPath !== undefined && (await hasSystemPath(`${CGROUP_ROOT}/cgroup.controllers`));
  const files = isV2 ? CGROUP_V2_FILES : CGROUP_V1_FILES;

  // Without a cgroup namespace, the files of the process are in the directory of its cgroup path, so that directory comes first.
  // For the path "/", and for cgroup v1, the files are in the root directory only.
  const hasOwnDirectory = isV2 && unifiedPath !== "/";
  const directories = hasOwnDirectory ? [`${CGROUP_ROOT}${unifiedPath}`, CGROUP_ROOT] : [CGROUP_ROOT];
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
  const label = CPU_QUOTA_LABEL;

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
