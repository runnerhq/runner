"use client";
import { useEffect, useState } from "react";
import useSWR, { useSWRConfig } from "swr";
import { api, type User } from "@/lib/api";
import { denial, pages, title, permissions } from "@/lib/access";
import { Brand, Theme } from "./site";
import { State, Data, Action, Gate } from "./ui";
import { Devices, Runs, Details } from "./work";
import { Machines } from "./machines";
import { Views, Storage, Groups } from "./resources";
import { Administration } from "./administration";
import { Billing } from "./billing";
export function ConsoleLayout({ path }: { path: string }) {
  const session = useSWR("identity", api.whoami, { refreshInterval: 30000 });
  const workspace = useSWR(
    session.data?.state === "ready" ? "workspace" : null,
    api.workspace,
  );
  const user = session.data?.state === "ready" ? session.data.data : null;
  const info =
    workspace.data?.state === "ready" ? workspace.data.data : undefined;
  const active = user
    ? {
        ...user,
        workspace: user.workspace ?? info,
        license: user.license ?? info?.license,
      }
    : null;
  const reason = active ? denial(path, active) : null;
  const waiting = !!reason && !user?.license && workspace.isLoading;
  useEffect(() => {
    if (reason && !waiting) location.replace("/unauthorized?reason=" + reason);
  }, [reason, waiting]);
  if (!active || reason)
    return (
      <main className="reading">
        <Brand />
        <Theme />
        <State result={session.data} retry={() => session.mutate()}>
          {() => "Checking access…"}
        </State>
        <a href="/login">Sign in</a>
      </main>
    );
  return <Shell path={path} user={active} />;
}
function Shell({ user, path }: { user: User; path: string }) {
  const { mutate } = useSWRConfig();
  const [status, set] = useState("Reconnecting"),
    [generation, reset] = useState(0);
  useEffect(
    () =>
      api.stream(set, () => {
        void mutate("groups", api.listTaskGroups(), { revalidate: false });
        void mutate("cache-size", api.cacheSize(), { revalidate: false });
        void mutate((key) => key !== "groups" && key !== "cache-size");
      }),
    [mutate, generation],
  );
  return (
    <>
      <header>
        <div className="wrap bar">
          <Brand />
          <Theme />
        </div>
      </header>
      <main className="wrap console">
        <nav aria-label="Workspace">
          {Object.entries(pages)
            .slice(0, 9)
            .map(([url, name]) => (
              <a
                href={"/" + url}
                aria-current={
                  url === path || path.startsWith(url + "/")
                    ? "page"
                    : undefined
                }
                key={url}
              >
                {name}
              </a>
            ))}
          <a href="/docs">Docs</a>
          <Action
            label="Sign out"
            action={async () => {
              set("Disconnected");
              const r = await api.logout();
              if (r.state === "ready") location.replace("/login");
              return r;
            }}
          />
        </nav>
        <div className="row no-print">
          <strong>{user.workspace?.name ?? "Workspace not reported"}</strong>
          {user.license?.tier ?? "Plan not reported"}
          <span>{user.role}</span>
          <span role="status">{status}</span>
          <button
            onClick={() => {
              void mutate(() => true);
              reset((n) => n + 1);
            }}
          >
            Refresh
          </button>
        </div>
        <h1>{title(path)}</h1>
        {path === "dashboard" ? (
          <Dashboard user={user} />
        ) : path === "devices" ? (
          <Views
            items={{
              devices: ["Devices", <Devices user={user} />],
              storage: ["Storage and snapshots", <Storage user={user} />],
            }}
          />
        ) : path === "machines" || path.startsWith("machines/") ? (
          <Machines user={user} name={path.split("/")[1]} />
        ) : path === "runs" ? (
          <Views
            items={{
              runs: ["Runs", <Runs />],
              groups: ["Task groups", <Groups user={user} />],
            }}
          />
        ) : path.startsWith("runs/") ? (
          <Details id={path.slice(5)} user={user} status={status} />
        ) : /^(billing|invoices)/.test(path) ? (
          <Billing path={path} user={user} />
        ) : (
          <Administration path={path} user={user} />
        )}
      </main>
    </>
  );
}
function Dashboard({ user }: { user: User }) {
  const { admin, enterprise } = permissions(user);
  return (
    <>
      <div className="cols">
        <div>
          <h2>Devices</h2>
          <p>
            {user.license?.used ?? "Usage not reported"} of{" "}
            {user.license?.limit ?? "unreported limit"}
          </p>
          <a href="/devices">View devices</a>
        </div>
        <div>
          <h2>Jobs</h2>
          <Data name="metrics" load={api.metrics}>
            {(v) => (
              <p>
                Active: {v.active_jobs ?? "Not reported"}
                <br />
                Queued: {v.queued_jobs ?? "Not reported"}
              </p>
            )}
          </Data>
        </div>
        <div>
          <h2>System health</h2>
          <Data name="health" load={api.health}>
            {(v) => (
              <>
                <p>{v.status}</p>
                {v.warnings?.map((w) => (
                  <p key={w} role="status">
                    {w}
                  </p>
                ))}
              </>
            )}
          </Data>
        </div>
      </div>
      <h2>Recent runs</h2>
      <Runs recent />
      <a href="/runs">All runs</a>
      <section className="panel">
        <h2>Automatic backup hub</h2>
        {!enterprise ? (
          <Gate plan="Enterprise" />
        ) : !admin ? (
          <p>Requires the Admin role.</p>
        ) : (
          <Data name="ha" load={api.ha}>
            {(h) => {
              const primary = h.holder_id === h.node_id;
              return (
                <>
                  <p>{h.enabled ? h.local_role : "Not enabled"}</p>
                  {h.enabled && (
                    <Action
                      label={primary ? "Step down primary" : "Promote standby"}
                      confirm="Changing the active hub can interrupt new work. Confirm that the other hub is ready for this change."
                      action={() =>
                        primary
                          ? api.stepDown(h.node_id, h.term)
                          : api.promote(h.node_id, h.term)
                      }
                    />
                  )}
                </>
              );
            }}
          </Data>
        )}
      </section>
    </>
  );
}
