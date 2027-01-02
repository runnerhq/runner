import { parse } from "lossless-json";
import { z } from "zod";
export function decode(raw: string) {
  return parse(
    raw,
    (key, value) =>
      typeof value === "number" &&
      [
        "seq",
        "sequence",
        "generation",
        "term",
        "next_cursor",
        "job_id",
        "swarm_id",
      ].includes(key)
        ? String(value)
        : value,
    (token) => {
      const n = Number(token);
      return Number.isSafeInteger(n) ||
        (!Number.isInteger(n) && Number.isFinite(n))
        ? n
        : token;
    },
  );
}
export const integer = z
  .union([z.int().nonnegative(), z.string().regex(/^\d+$/)])
  .transform(String);
const id = z
    .string()
    .min(1)
    .refine((v) => ![".", ".."].includes(v) && !/[\\/]/.test(v)),
  optional = z.string().nullish();
export const machine = z.object({
  id,
  name: id,
  state: z.string(),
  backend: optional,
  host_device: optional,
  platform: optional,
  wsl2: z.boolean().optional(),
  vcpu_count: integer.nullish(),
  mem_size_mib: integer.nullish(),
  disk_size_mib: integer.nullish(),
  network_rule: optional,
  port_shares: z.array(z.string()).nullish(),
  snapshot_count: integer.nullish(),
});
export type Machine = z.infer<typeof machine>;
export const group = z.object({
  swarm_id: id,
  active_jobs: integer,
  status: z.string(),
  assigned_devices: z.array(z.string()).nullish(),
  priority: z.union([integer, z.string()]).nullish(),
});
export const snapshot = z.object({
  id,
  name: z.string(),
  device: optional,
  workspace: id,
  size_bytes: integer.nullish(),
  created_at: optional,
});
export const arbitration = z.object({
  generation: integer,
  owner: z.enum(["idle", "human", "agent"]),
  owner_actor: optional,
});
export type Lease = z.infer<typeof arbitration>;
export type ScreenInput =
  | { type: "click"; x: number; y: number; button: string }
  | { type: "type_text"; text: string }
  | { type: "press_key"; key: string }
  | { type: "scroll"; x: number; y: number; dx: number; dy: number };
const rect = z.object({
  x: z.int(),
  y: z.int(),
  w: z.int().nonnegative(),
  h: z.int().nonnegative(),
});
const node = z.object({
  id,
  role: z.string(),
  name: z.string(),
  bounds: rect,
  get children(): z.ZodArray<typeof node> {
    return z.array(node);
  },
});
export type NodeInfo = z.infer<typeof node>;
export const tree = z.object({
  available: z.boolean(),
  detail: optional,
  elements: z.array(node).optional(),
});
const dimension = z.int().positive().max(8192);
const frame = z.object({
  seq: integer,
  width: dimension,
  height: dimension,
  tiles: z.array(rect.extend({ png_b64: z.string() })),
});
export type Frame = z.infer<typeof frame>;
type Connection = (
  state: "Connected" | "Reconnecting" | "Disconnected" | "Not connected",
) => void;
function stream(
  url: string,
  status: Connection,
  handlers: Record<string, (data: unknown) => void>,
) {
  const source = new EventSource(url, { withCredentials: true });
  const end = () => {
    source.close();
    status("Disconnected");
  };
  source.onerror = (e) => {
    if (e instanceof MessageEvent || source.readyState === 2) end();
    else status("Reconnecting");
  };
  for (const event of ["gone", "exited", "expired", "session_expired"])
    source.addEventListener(event, end);
  for (const [event, handle] of Object.entries(handlers))
    source.addEventListener(event, (e) => {
      if (source.readyState === 2) return;
      try {
        handle(decode((e as MessageEvent<string>).data));
      } catch {
        end();
      }
    });
  return () => source.close();
}
export function openScreen(
  path: string,
  options: { status: Connection; draw: (frame: Frame) => void },
) {
  return stream(path + "screen/stream", options.status, {
    frame: (data) => options.draw(frame.parse(data)),
  });
}
export function openPty(
  path: string,
  options: {
    cols: number;
    rows: number;
    status: Connection;
    ready: (session: string) => void;
    write: (bytes: Uint8Array, reset: boolean) => void;
  },
) {
  const params = new URLSearchParams({
    client_id: crypto.randomUUID(),
    cols: String(options.cols),
    rows: String(options.rows),
    read_only: "false",
  });
  const bytes = (value: unknown) =>
    Uint8Array.from(atob(z.string().parse(value)), (c) => c.charCodeAt(0));
  return stream(path + "pty/stream?" + params, options.status, {
    ready: (data) =>
      options.ready(z.object({ session_id: id }).parse(data).session_id),
    data: (data) =>
      options.write(
        bytes(
          z.object({ seq: integer, data_b64: z.string() }).parse(data).data_b64,
        ),
        false,
      ),
    resync: (data) =>
      options.write(
        bytes(
          z.object({ seq: integer, text_b64: z.string() }).parse(data).text_b64,
        ),
        true,
      ),
  });
}
