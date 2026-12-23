/**
 * Broad access, narrowed by permissions (step 8).
 *
 * The agent may reach the whole system (its scope, "/" on a server). What it
 * may not do is decided here and in the rules, strongest first:
 *
 * - the hard floor: Outpost's own files, keys and settings, and the cloud
 *   metadata service. Never, in any mode; only the server's own settings
 *   define it;
 * - secrets (private keys, password hashes, cloud credentials, .env files):
 *   never read or changed, because everything the AI reads goes to the AI
 *   gateway, unless the server's settings allow a path (OUTPOST_SECRETS_ALLOW);
 * - critical places (SSH access, sudo, users, firewall, network, disks,
 *   boot): changing them always asks, even in Auto, because a mistake there
 *   can lock the owner out of the server.
 *
 * Everything else is ordinary: inside the working folder it is normal work,
 * outside it is risky (asks unless the mode or a rule says otherwise).
 */
import path from "node:path";

const isWindows = process.platform === "win32";
const isMac = process.platform === "darwin";

/**
 * Forward slashes everywhere, and on Windows lower-case with the drive taken
 * off (C:\etc\ssh -> /etc/ssh): for pattern checks only. macOS ignores case too,
 * and its /etc, /var and /tmp are links into /private.
 */
export function slashed(p: string): string {
  const s = p.split(path.sep).join("/");
  if (isWindows) return s.replace(/^[a-zA-Z]:/, "").toLowerCase();
  return isMac ? macSlashed(s) : s;
}

export function macSlashed(p: string): string {
  return p.toLowerCase().replace(/^\/private(?=\/(etc|var|tmp)(\/|$))/, "");
}

/** Windows' secret places, on any drive: lower-case, forward slashes, no drive. */
const WINDOWS_SECRETS: RegExp[] = [
  /^\/windows\/(system32|syswow64)\/config\/(sam|security|system|software|default)(\.|$)/,
  /^\/windows\/(system32|syswow64)\/config\/(regback|systemprofile\/appdata\/[^/]+\/microsoft\/(credentials|protect|vault|crypto))(\/|$)/,
  /^\/windows\/repair(\/|$)/,
  /^\/windows\/ntds(\/|$)/,
  /^\/windows\/(panther\/|system32\/sysprep\/)(.*\/)?(unattend|sysprep|autounattend)[^/]*\.(xml|inf)$/,
  /^\/(programdata|users\/[^/]+\/appdata\/(roaming|local))\/microsoft\/(credentials|protect|vault|crypto|systemcertificates)(\/|$)/,
  /^\/users\/[^/]+\/appdata\/.*\/(login data|cookies|key4\.db|logins\.json|consolehost_history\.txt)$/,
  /^\/programdata\/ssh\/ssh_host_[^/]*_key$/,
  /^\/programdata\/amazon\/(ec2|ssm)\/.*(instancedata|vault|credentials)/,
];

/** Windows' own places: a change there can stop it starting, or lock people out. */
const WINDOWS_CRITICAL: Array<[RegExp, string]> = [
  [/^\/programdata\/ssh(\/|$)/, "SSH access"],
  [/\/\.ssh(\/|$)/, "SSH access"],
  [/^\/windows\/system32\/drivers\/etc(\/|$)/, "networking"],
  [/^\/windows\/(?!temp(\/|$))|^\/windows$/, "Windows itself"],
  [/^\/(boot|efi|recovery|system volume information)(\/|$)|^\/(bootmgr|bcd|pagefile\.sys|hiberfil\.sys)$/, "how Windows starts"],
];

const windowsForm = (p: string) => p.replace(/\\/g, "/").replace(/^[a-zA-Z]:/, "").toLowerCase();

export function windowsSecret(abs: string): boolean {
  const s = windowsForm(abs);
  return WINDOWS_SECRETS.some((r) => r.test(s)) || s.split("/").some((seg) => SECRET_NAMES.some((r) => r.test(seg)));
}

export function windowsCritical(abs: string): string | null {
  const s = windowsForm(abs);
  for (const [r, what] of WINDOWS_CRITICAL) if (r.test(s)) return what;
  return null;
}

/** macOS places, after macSlashed. */
const MAC_SECRETS: RegExp[] = [
  /^(\/users\/[^/]+|\/var\/root)?\/library\/keychains(\/|$)/,
  /^\/var\/db\/(dslocal|krb5kdc|shadow)(\/|$)/,
  /^\/etc\/(master\.passwd|krb5\.keytab)$/,
  /^\/users\/[^/]+\/library\/(cookies|application support\/.*\/(login data|cookies|key4\.db|logins\.json))/,
];
const MAC_CRITICAL: Array<[RegExp, string]> = [
  [/^\/(system|usr\/(bin|sbin|lib|libexec)|bin|sbin)(\/|$)/, "macOS itself"],
  [/^\/library\/(preferences\/(systemconfiguration|com\.apple\.alf[^/]*)|security|extensions)(\/|$)/, "networking, the firewall or security"],
  [/^\/(library\/launchdaemons\/com\.apple|etc\/(pf\.conf|pf\.anchors|master\.passwd))/, "Apple's services or the firewall"],
];

/** For tests, and used on macOS. */
export const macSecret = (abs: string) => MAC_SECRETS.some((r) => r.test(macSlashed(abs)));
export const macCritical = (abs: string) => MAC_CRITICAL.find(([r]) => r.test(macSlashed(abs)))?.[1] ?? null;

/**
 * Secret places by absolute path (Linux). Names that are secret anywhere
 * (.env, .ssh, *.pem, *.key, id_rsa...) are in the guard's protected names.
 */
const SECRET_PATHS: RegExp[] = [
  /^\/etc\/(g?shadow)-?$/,
  /^\/etc\/ssh\/ssh_host_[^/]*_key$/,
  /^\/etc\/ssl\/private(\/|$)/,
  /^\/etc\/letsencrypt\/(live|archive|keys|accounts)(\/|$)/,
  /^\/etc\/sudoers\.d\/.*\.pass$/,
  /^\/proc\/[^/]+\/(environ|mem|maps|auxv)$/,
  /^\/proc\/kcore$/,
  /^\/var\/lib\/cloud\/instances?\/.*user-data/,
];

/** Names that hold credentials wherever they are (beyond the guard's protected names). */
const SECRET_NAMES: RegExp[] = [
  /^\.aws$/,
  /^\.azure$/,
  /^\.kube$/,
  /^\.gnupg$/,
  /^\.docker$/,
  /^\.netrc$/,
  /^\.pgpass$/,
  /^\.my\.cnf$/,
  /^\.git-credentials$/,
  /^\.vault-token$/,
  /^gcloud$/,
];

export function isSecretPath(abs: string): boolean {
  if (isWindows && windowsSecret(abs)) return true;
  if (isMac && macSecret(abs)) return true;
  const s = slashed(abs);
  if (SECRET_PATHS.some((r) => r.test(s))) return true;
  return s.split("/").some((seg) => SECRET_NAMES.some((r) => r.test(seg)));
}

/**
 * Places where a change can lock the owner out or break the server's access.
 * Changing anything here always asks, in every mode.
 */
const CRITICAL_PATHS: Array<[RegExp, string]> = [
  [/^\/etc\/ssh(\/|$)/, "SSH access"],
  [/\/\.ssh(\/|$)/, "SSH access"],
  [/^\/etc\/(sudoers|sudoers\.d)(\/|$)/, "who may use sudo"],
  [/^\/etc\/(passwd|group|shadow|gshadow|login\.defs|subuid|subgid)-?$/, "user accounts"],
  [/^\/etc\/(pam\.d|security)(\/|$)/, "how people sign in"],
  [/^\/etc\/(fstab|crypttab|mdadm)(\/|$)/, "disks"],
  [/^\/etc\/(network|netplan|NetworkManager|systemd\/network|systemd\/resolved\.conf|resolv\.conf|hosts|hostname|dhcp)(\/|$)/, "networking"],
  [/^\/etc\/(ufw|iptables|nftables\.conf|nftables\.d|firewalld|default\/ufw)(\/|$)/, "the firewall"],
  [/^\/(boot)(\/|$)/, "booting"],
  [/^\/etc\/default\/grub(\.d)?(\/|$)/, "booting"],
  [/^\/etc\/(systemd\/system\/(ssh|sshd|networking|systemd-networkd|NetworkManager)[^/]*)(\/|$)/, "SSH or networking services"],
  [/^\/(dev|proc|sys)(\/|$)/, "the kernel and devices"],
];

/** Why changing `abs` is critical, or null. */
export function criticalPath(abs: string): string | null {
  const s = slashed(abs);
  for (const [r, what] of CRITICAL_PATHS) if (r.test(s)) return what;
  if (isWindows) return windowsCritical(abs);
  return isMac ? macCritical(abs) : null;
}

/** Hosts that hand out cloud credentials to anything on the machine. Never reachable. */
export const METADATA_HOSTS = ["169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "metadata.goog", "100.100.100.200", "169.254.170.2"];

export function mentionsMetadata(text: string): boolean {
  const t = text.toLowerCase();
  return METADATA_HOSTS.some((h) => t.includes(h));
}

/** On macOS /var/x and /private/var/x are one place, and case doesn't count: from one to the other. */
export const macRelative = (from: string, to: string) => path.posix.relative(macSlashed(from), macSlashed(to));
export const relativePath = (from: string, to: string) => (isMac ? macRelative(from, to) : path.relative(from, to));

/** True if `child` is `root` or inside it (case-insensitive on Windows and macOS, as their disks are). */
export function within(root: string, child: string): boolean {
  const rel = relativePath(root, child);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * The places the agent may reach and the floor under them, from the server's
 * settings. A guard without one works as before step 8: only its own folder.
 */
export type AccessScope = {
  /** Folders the agent may reach (real paths). "/" on a server: the whole system. */
  roots: string[];
  /** Outpost's own files and folders (real paths): never touched. */
  floor: string[];
  /** Secret paths the server's settings allow anyway (real paths). */
  secretsAllowed: string[];
};

export function inFloor(scope: AccessScope | null, abs: string): boolean {
  return !!scope?.floor.some((f) => within(f, abs));
}

export function secretAllowed(scope: AccessScope | null, abs: string): boolean {
  return !!scope?.secretsAllowed.some((a) => within(a, abs));
}

export const FLOOR_REASON = "that is Outpost's own (its program, keys, settings or records), which it never touches";
export const SECRET_REASON =
  "it holds secrets (keys, passwords, credentials); anything read goes to the AI gateway, so secrets are off unless the server's settings allow this path (OUTPOST_SECRETS_ALLOW)";
