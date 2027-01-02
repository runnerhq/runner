import { useSearchParams } from "next/navigation";
import { type ReactNode } from "react";
import { api, type User } from "@/lib/api";
import { permissions } from "@/lib/access";
import { Action, Data, Table } from "./ui";
export function Views({
  items,
}: {
  items: Record<string, [string, ReactNode]>;
}) {
  const query = useSearchParams().get("tab") ?? "";
  const key = Object.hasOwn(items, query) ? query : Object.keys(items)[0];
  return (
    <section className="stack resource">
      <div className="view-links" role="navigation" aria-label="Views">
        {Object.entries(items).map(([id, [label]]) => (
          <a
            key={id}
            href={"?tab=" + id}
            aria-current={id === key ? "page" : undefined}
          >
            {label}
          </a>
        ))}
      </div>
      {items[key][1]}
    </section>
  );
}
export function Groups({ user }: { user: User }) {
  return (
    <>
      <h2>Parallel tasks and assistant groups</h2>
      <Data name="groups" load={api.listTaskGroups} empty="No task groups yet.">
        {(groups) => (
          <Table
            labels={[
              "Group ID",
              "Active tasks",
              "Assigned devices",
              "Status",
              "Priority",
              "Actions",
            ]}
            rows={groups.map((g) => [
              g.swarm_id,
              g.active_jobs,
              g.assigned_devices?.join(", ") ?? undefined,
              g.status,
              g.priority,
              permissions(user).operator ? (
                <Action
                  key={g.swarm_id}
                  label="Stop group"
                  confirm={`Stop all work in ${g.swarm_id}? Running tasks may lose progress.`}
                  action={() => api.kill(g.swarm_id)}
                />
              ) : (
                "Read only"
              ),
            ])}
          />
        )}
      </Data>
    </>
  );
}
function bytes(value?: string | null) {
  return value == null
    ? undefined
    : BigInt(value).toLocaleString("en-US") + " bytes";
}
export function Storage({ user }: { user: User }) {
  return (
    <>
      <h2>Device storage</h2>
      <Data name="storage" load={api.fleet} empty="No devices connected.">
        {(devices) => (
          <Table
            labels={["Device", "Free space", "Cache size", "Snapshot size"]}
            rows={devices.map((d) => [
              d.hostname,
              bytes(d.free_bytes),
              bytes(d.cache_bytes),
              bytes(d.snapshot_bytes),
            ])}
          />
        )}
      </Data>
      <section className="panel">
        <h2>Coordinator cache</h2>
        <Data name="cache-size" load={api.cacheSize}>
          {(size) => <p>{bytes(size)}</p>}
        </Data>
        {permissions(user).operator && (
          <Action
            label="Clear unused cache"
            action={api.prune}
            confirm="Remove unused layers from the coordinator cache? Later jobs may need to download them again."
          />
        )}
      </section>
      <Snapshots user={user} />
    </>
  );
}
export function Snapshots({ user, name }: { user: User; name?: string }) {
  return (
    <>
      <h2>Saved snapshots</h2>
      <Data name="snapshots" load={api.snapshots} empty="No saved snapshots.">
        {(all) => {
          const rows = all.filter((s) => !name || s.workspace === name);
          return !rows.length ? (
            <p>No saved snapshots.</p>
          ) : (
            <Table
              labels={[
                "Name",
                "Source device",
                "Workspace",
                "Size",
                "Created",
                "Actions",
              ]}
              rows={rows.map((s) => [
                s.name,
                s.device,
                s.workspace,
                bytes(s.size_bytes),
                s.created_at,
                permissions(user).operator ? (
                  <div key={s.id} className="row">
                    <Action
                      label="Restore"
                      confirm={`Restore ${s.name} to ${s.workspace}? Current changes may be lost.`}
                      action={() => api.snapshotAction(s.id, "restore")}
                    />
                    <Action
                      label="Delete"
                      confirm={`Permanently delete ${s.name} from ${s.workspace}?`}
                      action={() => api.snapshotAction(s.id, "delete")}
                    />
                  </div>
                ) : (
                  "Read only"
                ),
              ])}
            />
          );
        }}
      </Data>
    </>
  );
}
