import { useState } from "react";
import useSWR from "swr";
import useSWRInfinite from "swr/infinite";
import { api, type User, type Device, type Run } from "@/lib/api";
import { permissions } from "@/lib/access";
import { Action, Filter, Table, State, Data, Gate } from "./ui";
import { Counting } from "./pricing";
const platform = (d: Device) => (d.wsl2 ? "Windows with WSL2" : d.platform);
const connection = (d: Device) =>
  d.draining
    ? "Draining"
    : (d.status ?? (d.last_heartbeat_secs_ago != null ? "Connected" : null));
export function Devices({ user }: { user: User }) {
  const [search, q] = useState(""),
    [os, o] = useState(""),
    [status, s] = useState(""),
    [role, r] = useState("");
  const { operate, team } = permissions(user);
  return (
    <>
      <p>
        {user.license?.used ?? "Usage not reported"} of{" "}
        {user.license?.limit ?? "unreported limit"} devices
      </p>
      <Counting />
      <div className="row">
        <Filter label="Device name" value={search} set={q} />
        <Filter
          label="Platform"
          value={os}
          set={o}
          options={["Linux", "macOS", "Windows", "Windows with WSL2"]}
        />
        <Filter
          label="Status"
          value={status}
          set={s}
          options={["Connected", "Draining", "Offline"]}
        />
        <Filter
          label="Role"
          value={role}
          set={r}
          options={["Coordinator", "Worker"]}
        />
      </div>
      {!team ? (
        <Gate />
      ) : (
        !operate && <p>Device changes require Operator or Admin access.</p>
      )}
      <Data
        name="fleet"
        load={api.fleet}
        empty={
          <>
            No devices connected yet.{" "}
            <a href="/docs">Connect your first computer</a>.
          </>
        }
      >
        {(fleet) => {
          const list = fleet.filter(
            (d) =>
              d.hostname.toLowerCase().includes(search.toLowerCase()) &&
              (!os || platform(d) === os) &&
              (!status || connection(d) === status) &&
              (!role || d.role?.toLowerCase() === role.toLowerCase()),
          );
          return list.length ? (
            <Table
              labels={[
                "Device",
                "Platform",
                "Role",
                "Status",
                "Last seen",
                "Actions",
              ]}
              rows={list.map((d) => [
                d.hostname,
                platform(d),
                d.role,
                connection(d),
                d.last_seen ??
                  (d.last_heartbeat_secs_ago != null
                    ? `${d.last_heartbeat_secs_ago} seconds ago`
                    : null),
                <div className="stack" key={d.runner_id}>
                  <details>
                    <summary>Inspect</summary>Capacity: {d.capacity} jobs.{" "}
                    {d.compute_units != null &&
                      `Compute units: ${d.compute_units}`}
                    {d.wsl2 && " Paired as one device."}
                  </details>
                  {operate && (
                    <>
                      <Action
                        label={
                          connection(d) === "Draining" ? "Undrain" : "Drain"
                        }
                        action={() =>
                          api.drain(d.runner_id, connection(d) === "Draining")
                        }
                      />
                      <Action
                        label="Remove retired device"
                        confirm={`Removing ${d.hostname} frees its slot immediately.`}
                        action={() => api.retireDevice(d.runner_id)}
                      />
                    </>
                  )}
                </div>,
              ])}
            />
          ) : (
            <p>No matching devices.</p>
          );
        }}
      </Data>
      <details>
        <summary>Inspect coordinator hardware</summary>
        <Data name="hardware" load={api.hardware}>
          {(h) => (
            <p>
              Compute units: {h.compute_units ?? "Not reported"}. Memory type:{" "}
              {h.memory?.tier ?? "Not reported"}.
            </p>
          )}
        </Data>
      </details>
      <section className="panel">
        <h2>Connect a device</h2>
        <p>
          Install the matching release for Linux, macOS or Windows. On a spare
          PC or rented server use SSH, an encrypted remote connection, rather
          than unencrypted HTTP. Register the worker with your coordinator and
          check the device list.
        </p>
        <a href="/docs">Read connection steps</a>
      </section>
    </>
  );
}
export function Runs({ recent = false }: { recent?: boolean }) {
  const [search, q] = useState(""),
    [status, s] = useState(""),
    [device, d] = useState("");
  const fleet = useSWR(recent ? null : "fleet", api.fleet);
  const pages = useSWRInfinite(
    (i, prior: Awaited<ReturnType<typeof api.work>> | null) => {
      if (i && (!prior || prior.state !== "ready" || !prior.data.next_cursor))
        return null;
      return [
        "work",
        status,
        device,
        prior?.state === "ready" ? prior.data.next_cursor : "",
      ] as const;
    },
    ([, filter, key, cursor]) => api.work(filter, key, cursor ?? undefined),
  );
  const last = pages.data?.at(-1);
  const rows = pages.data
    ?.flatMap((p) => (p.state === "ready" ? p.data.items : []))
    .filter((r) =>
      [r.seq, r.summary, r.device]
        .join(" ")
        .toLowerCase()
        .includes(search.toLowerCase()),
    )
    .slice(0, recent ? 5 : undefined);
  return (
    <>
      {!recent && (
        <div className="row">
          <Filter label="Search loaded runs" value={search} set={q} />
          <Filter
            label="Status"
            options={["Queued", "Running", "Completed", "Failed", "Cancelled"]}
            value={status}
            set={s}
          />
          <label>
            Device
            <select value={device} onChange={(e) => d(e.target.value)}>
              <option value="">All</option>
              {fleet.data?.state === "ready" &&
                fleet.data.data.map((v) => (
                  <option key={v.runner_id} value={v.runner_id}>
                    {v.hostname}
                  </option>
                ))}
            </select>
          </label>
          <button
            onClick={() => {
              q("");
              d("");
              s("");
            }}
          >
            Clear filters
          </button>
        </div>
      )}
      <State result={last} retry={() => pages.mutate()}>
        {(page) => (
          <>
            {rows?.length ? (
              <Table
                labels={[
                  "Run ID",
                  "Job",
                  "Device",
                  "Status",
                  "Duration",
                  "Started",
                  "Action",
                ]}
                rows={rows.map((r) => [
                  r.seq,
                  r.summary,
                  r.device,
                  r.status,
                  r.duration,
                  r.started,
                  <a key={r.seq} href={"/runs/" + encodeURIComponent(r.seq)}>
                    View details
                  </a>,
                ])}
              />
            ) : (
              <p>
                No matching runs. Check your filters or start a build on a
                connected device.
              </p>
            )}
            {!recent && page.next_cursor && (
              <button
                disabled={pages.isValidating}
                onClick={() => pages.setSize(pages.size + 1)}
              >
                Load more
              </button>
            )}
          </>
        )}
      </State>
    </>
  );
}
export function Details({
  id,
  user,
  status,
}: {
  id: string;
  user: User;
  status: string;
}) {
  return (
    <>
      <a href="/runs">Back to runs</a>
      <Data name={"run:" + id} load={() => api.detail(id)}>
        {(run) => <RunView run={run} user={user} status={status} />}
      </Data>
    </>
  );
}
function RunView({
  run: r,
  user,
  status,
}: {
  run: Run;
  user: User;
  status: string;
}) {
  const [wrap, set] = useState(true),
    [notice, n] = useState("");
  const { operate, team } = permissions(user);
  return (
    <>
      <h2>{r.summary}</h2>
      <Table
        labels={[
          "Run ID",
          "Status",
          "Device",
          "Started",
          "Finished",
          "Duration",
        ]}
        rows={[[r.seq, r.status, r.device, r.started, r.finished, r.duration]]}
      />
      <p>
        How this job is separated from the host: {r.isolation ?? "Not reported"}
      </p>
      {!team ? (
        <Gate />
      ) : operate ? (
        <Action
          label="Cancel run"
          disabled={!r.job_id || !["Running", "Queued"].includes(r.status)}
          confirm={`Stop run ${r.seq}? Work in progress may be lost.`}
          action={() => api.cancel(r.job_id!)}
        />
      ) : (
        <p>Only Operators and Admins can cancel jobs.</p>
      )}
      <h2>Output</h2>
      {status !== "Connected" && <p>Log stream disconnected</p>}
      {r.output ? (
        <>
          <div className="row">
            <button aria-pressed={wrap} onClick={() => set(!wrap)}>
              Wrap lines
            </button>
            <button
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(r.output!);
                  n("Copied.");
                } catch {
                  n("Select the output and copy it manually.");
                }
              }}
            >
              Copy output
            </button>
            <span role="status">{notice}</span>
          </div>
          <pre
            className="font-mono panel"
            style={{ whiteSpace: wrap ? "pre-wrap" : "pre" }}
          >
            {r.output}
          </pre>
        </>
      ) : (
        <p>No output recorded yet.</p>
      )}
    </>
  );
}
