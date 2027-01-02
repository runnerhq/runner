import { useState } from "react";
import useSWR from "swr";
import { api, type Machine, type User, type NodeInfo } from "@/lib/api";
import { permissions } from "@/lib/access";
import { Action, Data, Filter, State, Table } from "./ui";
import { Views, Snapshots } from "./resources";
import { Live } from "./live";
const missing = "Not reported";
const platform = (m: Machine) =>
  m.wsl2 ? "Windows with WSL2 (1 device)" : (m.platform ?? missing);
const mib = (n?: string | null) => (n ? `${n} MiB` : missing);
function Controls({ m, user }: { m: Machine; user: User }) {
  return permissions(user).operator ? (
    <>
      <Action
        label="Stop"
        disabled={m.state.toLowerCase() === "stopped"}
        confirm={`Stop ${m.name}? Active work will be interrupted.`}
        action={() => api.control(m.name, "stop")}
      />
      <Action
        label="Delete"
        confirm={`Permanently delete ${m.name} and its local data? This cannot be undone.`}
        action={() => api.control(m.name, "remove")}
      />
    </>
  ) : null;
}
export function Machines({ name, user }: { name?: string; user: User }) {
  return (
    <>
      {name ? (
        <a href="/machines">Back to Machines</a>
      ) : (
        <p>
          Use isolated workspaces for builds, tests, sandboxed terminals,
          browser automation and desktop apps on your own devices.
        </p>
      )}
      <Data
        name="machines"
        load={api.machines}
        empty={
          <p>
            No isolated workspaces running yet.{" "}
            <a href="/docs">Read the setup guide</a>.
          </p>
        }
      >
        {(machines) => {
          if (!name) return <Inventory machines={machines} user={user} />;
          const m = machines.find((x) => x.name === name);
          return m ? (
            <Workspace key={m.id} m={m} user={user} />
          ) : (
            <p role="status">Workspace not found.</p>
          );
        }}
      </Data>
    </>
  );
}
function Inventory({ machines, user }: { machines: Machine[]; user: User }) {
  const [query, search] = useState(""),
    [host, setHost] = useState(""),
    [state, setState] = useState("");
  const hosts = [
    ...new Set(machines.flatMap((m) => (m.host_device ? [m.host_device] : []))),
  ].sort();
  const rows = machines.filter(
    (m) =>
      (!host || host === m.host_device) &&
      (!state || state.toLowerCase() === m.state.toLowerCase()) &&
      m.name.toLowerCase().includes(query.trim().toLowerCase()),
  );
  return (
    <div className="stack resource">
      <div className="filters">
        <Filter label="Search by name" value={query} set={search} />
        <Filter
          label="Status"
          value={state}
          set={setState}
          options={["Running", "Paused", "Stopped"]}
        />
        <Filter
          label="Host device"
          value={host}
          set={setHost}
          options={hosts}
        />
      </div>
      {!rows.length ? (
        <p role="status">No workspaces match your filters.</p>
      ) : (
        <Table
          labels={[
            "Workspace name",
            "Host device",
            "Platform",
            "Status",
            "CPU / Memory / Disk",
            "Actions",
          ]}
          rows={rows.map((m) => {
            const url = "/machines/" + encodeURIComponent(m.name);
            return [
              m.name,
              m.host_device,
              platform(m),
              m.state,
              <div key="resources">
                CPU: {m.vcpu_count ?? missing}
                <br />
                Memory: {mib(m.mem_size_mib)}
                <br />
                Disk: {mib(m.disk_size_mib)}
              </div>,
              <div key={m.id} className="stack">
                <a href={url}>Open terminal</a>
                <a href={url + "?tab=screen"}>Open screen</a>
                <a href={url + "?tab=details"}>Details</a>
                <Controls m={m} user={user} />
              </div>,
            ];
          })}
        />
      )}
    </div>
  );
}
function Workspace({ m, user }: { m: Machine; user: User }) {
  const [connection, status] = useState("Not connected"),
    [control, owner] = useState("Read only");
  const props = { m, user, status, owner };
  return (
    <>
      <section className="panel">
        <h2>{m.name}</h2>
        <div className="row">
          <span>Host: {m.host_device ?? missing}</span>
          <span>Status: {m.state}</span>
          <span role="status">
            {connection} · {control}
          </span>
        </div>
      </section>
      <Views
        items={{
          terminal: ["Terminal", <Live {...props} mode="terminal" />],
          screen: ["Screen", <Live {...props} mode="screen" />],
          elements: ["Screen Elements", <Elements name={m.name} />],
          details: ["Details", <Details m={m} user={user} />],
        }}
      />
      <p className="notice">
        Single-user terminal, browser and desktop access on your hardware is
        included on every plan, including both five-device Free plans. Shared
        takeover, team roles and takeover audit records require Team or
        Enterprise.
      </p>
    </>
  );
}
function Details({ m, user }: { m: Machine; user: User }) {
  return (
    <>
      <h2>Workspace details</h2>
      <dl className="facts">
        {Object.entries({
          "Host device": m.host_device,
          Platform: platform(m),
          CPU: m.vcpu_count,
          Memory: mib(m.mem_size_mib),
          Disk: mib(m.disk_size_mib),
          "Isolation mode": m.backend,
          "Network rule": m.network_rule,
          "Local port shares": m.port_shares
            ? m.port_shares.join(", ") || "None"
            : missing,
          "Snapshot count": m.snapshot_count,
        }).map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v ?? missing}</dd>
          </div>
        ))}
      </dl>
      <div className="row">
        <Controls m={m} user={user} />
      </div>
      {m.snapshot_count === "0" ? (
        <p>No saved snapshots.</p>
      ) : (
        <Snapshots name={m.name} user={user} />
      )}
    </>
  );
}
function outline(
  nodes: NodeInfo[],
  query: string,
  depth = 0,
): React.ReactNode[] {
  return nodes.flatMap((n) => {
    const { x, y, w, h } = n.bounds;
    const line = `${n.role} ${n.name} (${x}, ${y}, ${w} × ${h})`;
    const nested = outline(n.children, query, depth + 1);
    return line.toLowerCase().includes(query) || nested.length
      ? [
          <li
            key={n.id}
            style={{ paddingInlineStart: `${Math.min(depth, 8)}em` }}
          >
            {line}
          </li>,
          ...nested,
        ]
      : [];
  });
}
function Elements({ name }: { name: string }) {
  const [filter, set] = useState("");
  const { data, mutate, isValidating } = useSWR(["elements", name], () =>
    api.elements(name),
  );
  return (
    <>
      <div className="row">
        <Filter label="Search screen elements" value={filter} set={set} />
        <button disabled={isValidating} onClick={() => mutate()}>
          Refresh
        </button>
      </div>
      <State result={data} retry={() => mutate()}>
        {(v) => {
          if (!v.available || !v.elements?.length)
            return <p>Screen elements are unavailable. {v.detail}</p>;
          const lines = outline(v.elements, filter.trim().toLowerCase());
          return lines.length ? (
            <ul className="font-mono">{lines}</ul>
          ) : (
            <p>No matching elements.</p>
          );
        }}
      </State>
    </>
  );
}
