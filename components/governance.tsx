import { useState } from "react";
import useSWR from "swr";
import { api, type User } from "@/lib/api";
import { permissions } from "@/lib/access";
import { Form, Field, Table, Action, Data, Gate, State, Offline } from "./ui";
import { download } from "./billing";
export function Governance({ user }: { user: User }) {
  const { team, manage } = permissions(user);
  if (!team) return <Gate />;
  return (
    <>
      <p>
        Rules apply to computers you control. They do not create or rent
        servers.
      </p>
      {!team ? <Gate /> : !manage && <p>Only Admins can edit these rules.</p>}
      <h2>Device and job limits</h2>
      <Data name="policy" load={api.policy}>
        {(p) => (
          <Form
            disabled={!manage}
            label="Save rules"
            submit={(v) =>
              api.select({
                policy: v.policy,
                ...(v.jobs ? { max_jobs: Number(v.jobs) } : {}),
                ...(v.timeout ? { timeout: Number(v.timeout) } : {}),
                ...(v.network
                  ? { network: v.network, domains: v.domains }
                  : {}),
              })
            }
          >
            <Field
              name="policy"
              label="Device priority"
              options={[
                ...new Set([
                  p.policy,
                  "best-fit",
                  "local-first",
                  "max-headroom",
                ]),
              ]}
              initial={p.policy}
              disabled={!manage}
            />
            <p>
              Choose the smallest suitable computer, prefer local devices or
              prefer the most spare capacity.
            </p>
            {p.max_jobs != null && p.timeout != null ? (
              <>
                <Field
                  name="jobs"
                  label="Concurrent jobs per device"
                  type="number"
                  min={1}
                  initial={p.max_jobs}
                  disabled={!manage}
                />
                <Field
                  name="timeout"
                  label="Time limit in minutes"
                  type="number"
                  min={1}
                  initial={p.timeout}
                  disabled={!manage}
                />
              </>
            ) : (
              <p>Job limits are not reported.</p>
            )}
            <h2>Network access</h2>
            {p.network ? (
              <>
                <Field
                  name="network"
                  label="Outgoing connections"
                  disabled={!manage}
                  initial={p.network}
                  options={[
                    ...new Set([
                      p.network,
                      "Unrestricted",
                      "Public internet only",
                      "Allowed domains only",
                      "Offline",
                    ]),
                  ]}
                />
                <Field
                  name="domains"
                  label="Allowed domains, separated by commas"
                  initial={p.domains}
                  disabled={!manage}
                  optional
                />
              </>
            ) : (
              <Offline />
            )}
          </Form>
        )}
      </Data>
      <h2>Cost tracking</h2>
      {team ? (
        <Data
          name="charges"
          load={api.chargeback}
          empty="No costs recorded yet."
        >
          {(rows) => (
            <Table
              labels={["Team", "Month", "Total in US dollars"]}
              rows={rows.map((r) => [r.tenant, r.month, r.total_usd])}
            />
          )}
        </Data>
      ) : (
        <Gate />
      )}
      {manage && (
        <Action
          label="Clear unused cache"
          confirm="Delete unused temporary build data? Later builds may need to download it again."
          action={api.prune}
        />
      )}
    </>
  );
}
export function Integrations({ user }: { user: User }) {
  const { enterprise, team } = permissions(user);
  const links = useSWR(team ? "connections" : null, api.connections);
  return (
    <>
      <h2>Git hosting</h2>
      <p>Connect the services where your projects are stored.</p>
      {!team ? (
        <Gate />
      ) : (
        <>
          {links.data?.state === "not_connected" && <Offline />}
          {["GitHub", "GitLab", "Bitbucket"].map((name) => {
            const enabled =
              links.data?.state === "ready" && links.data.data.includes(name);
            return (
              <div className="row" key={name}>
                <strong>{name}</strong>
                {enabled ? "Connected" : "Not connected"}
                <Action
                  label={enabled ? "Disconnect" : "Connect"}
                  disabled={links.data?.state !== "ready"}
                  confirm={enabled ? `Disconnect ${name}?` : undefined}
                  action={() => api.connect(name, !enabled)}
                />
              </div>
            );
          })}
        </>
      )}
      <h2>Company single sign-in</h2>
      {!enterprise ? (
        <Gate plan="Enterprise" />
      ) : (
        <>
          <Form label="Save sign-in settings" submit={api.sso}>
            <Field
              name="issuer"
              type="url"
              label="Company sign-in service URL"
            />
            <Field name="client" label="Client ID" />
            <Field type="password" name="secret" label="Client secret" />
            {["Admin", "Operator", "Viewer"].map((r) => (
              <Field key={r} name={r} label={`Company group for ${r}`} />
            ))}
          </Form>
          <h2>Organization teams</h2>
          <Data name="tenants" load={api.tenants} empty="No teams enrolled.">
            {(rows) => (
              <Table
                labels={["Team", "Devices", "Limit"]}
                rows={rows.map((r) => [
                  r.name,
                  r.machine_count,
                  r.max_machines,
                ])}
              />
            )}
          </Data>
          <Form label="Enroll team" submit={(v) => api.enroll(v.token)}>
            <Field
              name="token"
              label="Single-use enrollment code"
              type="password"
            />
          </Form>
        </>
      )}
    </>
  );
}
export function Audit() {
  const [filters, set] = useState<Record<string, string>>({});
  const { data, mutate } = useSWR("audit", api.listAuditEvents);
  const rows =
    data?.state === "ready"
      ? data.data.filter(
          (r) =>
            ["actor", "action", "target"].every((k) =>
              String(r[k as "actor" | "action" | "target"])
                .toLowerCase()
                .includes(filters[k]?.toLowerCase() ?? ""),
            ) &&
            (!filters.from || r.time.slice(0, 10) >= filters.from) &&
            (!filters.to || r.time.slice(0, 10) <= filters.to),
        )
      : [];
  return (
    <>
      <h2>Tamper-evident activity records</h2>
      <div className="row">
        {["From", "To", "Actor", "Action", "Target"].map((label, i) => {
          const key = label.toLowerCase();
          return (
            <label key={label}>
              {label}
              <input
                type={i < 2 ? "date" : "text"}
                value={filters[key] ?? ""}
                onChange={(e) => set({ ...filters, [key]: e.target.value })}
              />
            </label>
          );
        })}
        <button onClick={() => set({})}>Reset filters</button>
      </div>
      <State result={data} retry={() => mutate()}>
        {() =>
          rows.length ? (
            <Table
              labels={[
                "Time",
                "Actor",
                "Role",
                "Action",
                "Target",
                "Outcome",
                "Details",
              ]}
              rows={rows.map((r) => [
                r.time,
                r.actor,
                r.role,
                r.action,
                r.target,
                r.outcome,
                <details key={r.time}>
                  <summary>Details</summary>
                  {r.details?.previousRole && r.details.newRole
                    ? `Role changed from ${r.details.previousRole} to ${r.details.newRole}`
                    : "No additional public details."}
                </details>,
              ])}
            />
          ) : (
            <p>No matching records.</p>
          )
        }
      </State>
      <div className="row">
        {(["CSV", "JSON"] as const).map((format) => (
          <Action
            key={format}
            label={"Export records as " + format}
            disabled={!rows.length}
            action={async () => {
              const r = await api.exportAuditEvents(format, filters);
              if (r.state !== "ready") return r;
              download(r.data, "audit." + format.toLowerCase());
              return { state: "ready", data: undefined };
            }}
          />
        ))}
      </div>
    </>
  );
}
