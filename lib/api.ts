import { z } from "zod";
const str = z.string(),
  num = z.number(),
  flag = z.boolean(),
  text = str.nullish(),
  id = str.min(1).refine((v) => v !== "." && v !== "..");
const roles = z.enum(["Viewer", "Operator", "Admin"]);
export type Role = z.infer<typeof roles>;
export type Plan = "Team" | "Enterprise";
const license = z.object({
  tier: z.enum([
    "Individual Free",
    "Team Starter Free",
    "Team",
    "Enterprise",
    "30-day evaluation",
  ]),
  features: z.enum(["Team", "Enterprise"]).optional(),
  used: num.optional(),
  limit: num.optional(),
  cycle: text,
  expires: text,
  renewal: text,
});
const identity = z.object({
  role: str
    .toLowerCase()
    .transform((s) => s.charAt(0).toUpperCase() + s.slice(1))
    .pipe(roles),
  email: text,
  name: text,
  workspace: z.object({ name: str }).nullish(),
  license: license.nullish(),
});
export type User = z.infer<typeof identity>;
export type Result<T = void> =
  | { state: "ready"; data: T }
  | {
      state:
        "loading" | "not_connected" | "unauthenticated" | "error" | "empty";
    }
  | { state: "forbidden_role"; role: Role }
  | { state: "license_required"; plan: Plan };
const device = z.object({
  runner_id: id,
  hostname: str,
  capacity: num,
  active_jobs: num.optional(),
  last_heartbeat_secs_ago: num.optional(),
  last_seen: text,
  platform: text,
  role: text,
  status: text,
  draining: flag.optional(),
  wsl2: flag.optional(),
  compute_units: num.nullish(),
});
export type Device = z.infer<typeof device>;
const run = z.object({
  seq: id,
  job_id: id.optional(),
  summary: text,
  status: str,
  device: text,
  duration: text,
  started: text,
  finished: text,
  isolation: text,
  output: text,
});
export type Run = z.infer<typeof run>;
export interface Registration {
  runner_id: string;
  hostname: string;
  capacity: number;
  supported_providers?: string[];
  compute_units?: number;
  gpu_slice_count?: number;
}
export interface Heartbeat {
  runner_id: string;
  cpu_usage: number;
  psi_pressure: number;
  active_jobs: number;
  compute_units?: number;
  gpu_slice_count?: number;
}
export type Member = {
  id: string;
  name: string;
  email: string;
  role: Role;
  status: "Active" | "Invited";
  joined: string;
};
export type Invoice = {
  id: string;
  number: string;
  date: string;
  plan: string;
  devices: number;
  amount: string;
  status: "Paid" | "Open" | "Void";
  receipt?: Blob;
  items: { label: string; amount: string }[];
};
export type AuditEvent = {
  time: string;
  actor: string;
  role: Role;
  action: string;
  target: string;
  outcome: "Allowed" | "Blocked" | "Failed";
  details?: { previousRole?: Role; newRole?: Role };
};
export type Preferences = {
  failures: boolean;
  offline: boolean;
  renewal: boolean;
};
export type Policy = {
  policy: string;
  max_jobs?: number;
  timeout?: number;
  network?: string;
  domains?: string;
};
const configured = process.env.NEXT_PUBLIC_RUNNER_API_URL;
function getBase() {
  if (!configured) return "";
  try {
    const u = new URL(configured);
    if (
      u.username ||
      u.password ||
      u.search ||
      u.hash ||
      !(
        u.protocol === "https:" ||
        (u.protocol === "http:" &&
          ["localhost", "127.0.0.1"].includes(u.hostname))
      )
    )
      return "";
    return u.href.replace(/\/$/, "") + "/api/v1/";
  } catch {
    return "";
  }
}
const base = getBase();
export const connected = Boolean(base);
let live: EventSource | undefined;
function expired() {
  live?.close();
  if (typeof window !== "undefined" && location.pathname !== "/login")
    location.replace("/login");
}
async function request<T>(
  path: string,
  schema: z.ZodType<T>,
  body?: object,
  role: Role = "Admin",
  plan: Plan = "Enterprise",
): Promise<Result<T>> {
  if (!base) return { state: "not_connected" };
  try {
    const r = await fetch(base + path, {
      method: body ? "POST" : "GET",
      body: body ? JSON.stringify(body) : undefined,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      credentials: "include",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(12000),
    });
    if (r.status === 401) {
      if (path !== "capabilities") expired();
      return { state: "unauthenticated" };
    }
    if (r.status === 403) {
      const info = await r.json().catch(() => null);
      return info?.upgrade || info?.code === "license_required"
        ? {
            state: "license_required",
            plan: info?.plan === "Team" ? "Team" : plan,
          }
        : {
            state: "forbidden_role",
            role: roles.safeParse(info?.required_role).data ?? role,
          };
    }
    if (
      [405, 501].includes(r.status) ||
      (r.status === 404 && !path.startsWith("work/"))
    )
      return { state: "not_connected" };
    if (!r.ok) return { state: "error" };
    const data = r.status === 204 ? undefined : await r.json();
    if (data?.error || data?.ok === false) return { state: "error" };
    const value = schema.parse(data);
    if (Array.isArray(value) && !value.length) return { state: "empty" };
    return { state: "ready", data: value };
  } catch {
    return { state: "error" };
  }
}
const post = (
  path: string,
  body: object = {},
  role: Role = "Admin",
  plan: Plan = "Enterprise",
) =>
  request(
    path,
    z.unknown().transform(() => {}),
    body,
    role,
    plan,
  );
const part = (s: string) => encodeURIComponent(id.parse(s));
// Service contracts without a backend route must never acknowledge a write.
function unavailable<T = void>(..._args: unknown[]): Promise<Result<T>> {
  return Promise.resolve({ state: "not_connected" });
}
export const api = {
  whoami: () => request("whoami", identity),
  logout: () => {
    live?.close();
    return post("logout");
  },
  capabilities: () =>
    request(
      "capabilities",
      z.object({
        sso: flag.optional(),
        ha: flag.optional(),
        team: flag.optional(),
        enterprise: flag.optional(),
      }),
    ),
  health: () =>
    request(
      "health",
      z.object({
        status: str,
        version: text,
        warnings: z.array(str).optional(),
      }),
    ),
  metrics: () =>
    request(
      "metrics",
      z.object({ active_jobs: num.optional(), queued_jobs: num.optional() }),
    ),
  hardware: () =>
    request(
      "hardware",
      z.object({
        compute_units: num.nullish(),
        memory: z.object({ tier: text }).nullish(),
      }),
    ),
  workspace: () =>
    request("workspace", z.object({ name: str, license: license.optional() })),
  stream(update: (status: string) => void, refresh: () => void) {
    if (!base) {
      update("Not connected");
      return;
    }
    const source = (live = new EventSource(base + "stream", {
      withCredentials: true,
    }));
    source.onopen = () => update("Connected");
    source.onerror = () => {
      update(source.readyState === 2 ? "Disconnected" : "Reconnecting");
      refresh();
    };
    let last = 0;
    source.onmessage = () => {
      if (Date.now() - last > 10000) {
        last = Date.now();
        refresh();
      }
    };
    for (const event of ["expired", "session_expired", "unauthenticated"])
      source.addEventListener(event, expired);
    return () => source.close();
  },
  fleet: () =>
    request(
      "fleet",
      z.object({ runners: z.array(device) }).transform((d) => d.runners),
    ),
  drain: (key: string, undo = false) =>
    post(
      `nodes/${part(key)}/${undo ? "undrain" : "drain"}`,
      {},
      "Operator",
      "Team",
    ),
  retireDevice: (key: string) => unavailable(key),
  work: (status = "", device = "", cursor = "") => {
    const q = new URLSearchParams();
    if (status) q.set("status", status);
    if (device) q.set("device", device);
    if (cursor) q.set("cursor", cursor);
    return request(
      "work?" + q,
      z.object({ items: z.array(run), next_cursor: text }),
    );
  },
  detail: (seq: string) =>
    request(
      "work/" + part(seq),
      run.refine((r) => r.seq === seq),
    ),
  cancel: (key: string) =>
    post("jobs/" + part(key) + "/cancel", {}, "Operator", "Team"),
  kill: (key: string) =>
    post("swarms/" + part(key) + "/kill", {}, "Operator", "Team"),
  policy: () =>
    request(
      "policy/selection",
      z.object({
        policy: str,
        max_jobs: num.optional(),
        timeout: num.optional(),
        network: str.optional(),
        domains: str.optional(),
      }),
      undefined,
      "Admin",
      "Team",
    ),
  select: (policy: Policy) => post("policy/selection", policy, "Admin", "Team"),
  chargeback: () =>
    request(
      "chargeback?format=json",
      z.array(z.object({ tenant: str, month: str, total_usd: num })),
      undefined,
      "Admin",
      "Team",
    ),
  prune: () => post("cache/prune", { dry_run: false }, "Admin", "Team"),
  tenants: () =>
    request(
      "tenants",
      z.array(
        z.object({
          tenant_id: id,
          name: str,
          machine_count: num,
          max_machines: num,
        }),
      ),
    ),
  enroll: (token: string) => post("tenants/enroll", { token }),
  ha: () =>
    request(
      "ha/status",
      z.object({
        enabled: flag,
        local_role: str,
        node_id: id,
        term: z.int(),
        holder_id: text,
      }),
    ),
  promote: (candidate_id: string, expected_term: number) =>
    post("ha/promote", { candidate_id, expected_term }),
  stepDown: (holder_id: string, expected_term: number) =>
    post("ha/step-down", { holder_id, expected_term }),
  login: (email: string, password: string) => unavailable(email, password),
  register: (fields: {
    name: string;
    email: string;
    password: string;
    type: string;
    workspace: string;
  }) => unavailable(fields),
  requestPasswordReset: (email: string) => unavailable(email),
  companyLogin: () => unavailable(),
  getProfile: () =>
    unavailable<{ email: string; name: string; notifications: Preferences }>(),
  updateProfile: (name: string, email: string) => unavailable(name, email),
  changePassword: (current: string, password: string) =>
    unavailable(current, password),
  updateNotifications: (prefs: Preferences) => unavailable(prefs),
  listMembers: () => unavailable<Member[]>(),
  inviteMember: (email: string, role: Role) => unavailable(email, role),
  updateMemberRole: (key: string, role: Role) => unavailable(key, role),
  removeMember: (key: string) => unavailable(key),
  listAuditEvents: () => unavailable<AuditEvent[]>(),
  exportAuditEvents: (
    format: "CSV" | "JSON",
    filters: Record<string, string>,
  ) => unavailable<Blob>(format, filters),
  getLicenseStatus: () =>
    unavailable<{
      tier: string;
      limit: number;
      validUntil: string;
      status: "Verified" | "Expired" | "Invalid" | "No license uploaded";
    }>(),
  uploadOfflineLicense: (file: File) => unavailable(file),
  clearOfflineLicense: () => unavailable(),
  listInvoices: () => unavailable<Invoice[]>(),
  getInvoice: (key: string) => unavailable<Invoice>(key),
  connections: () => unavailable<string[]>(),
  connect: (provider: string, enable: boolean) => unavailable(provider, enable),
  sso: (settings: Record<string, string>) => unavailable(settings),
};
