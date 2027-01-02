import { useState } from "react";
import {
  api,
  type User,
  type Role,
  type Member,
  type Preferences,
} from "@/lib/api";
import { permissions } from "@/lib/access";
import { Action, Form, Field, Table, Gate, Data, Offline } from "./ui";
import { Governance, Integrations, Audit } from "./governance";
const roles: Role[] = ["Viewer", "Operator", "Admin"];
const explanation =
  "Viewers can read devices and runs. Operators can also manage jobs and devices. Admins control people, policies and billing.";
export function Administration({ path, user }: { path: string; user: User }) {
  const { admin, operator, team } = permissions(user);
  switch (path) {
    case "settings/policy":
      return <Governance user={user} />;
    case "audit":
      return <Audit />;
    case "settings/integrations":
      return <Integrations user={user} />;
    case "account/settings":
      return <Settings user={user} />;
    case "account/users/invite":
      return (
        <>
          <a href="/account/users">Workspace members</a>
          <Form
            label="Send invitation"
            success="Invitation sent."
            submit={(v) => api.inviteMember(v.email, v.role as Role)}
          >
            <Field label="Email address" name="email" type="email" />
            <Field name="role" label="Role" options={roles} />
            <p>{explanation}</p>
          </Form>
        </>
      );
    case "account/users":
      return (
        <>
          {admin && <a href="/account/users/invite">Invite member</a>}
          <p>{explanation}</p>
          <Data
            name="members"
            load={api.listMembers}
            empty="No members listed. Ask an Admin to invite a member."
          >
            {(list) => (
              <Table
                labels={[
                  "Name",
                  "Email",
                  "Role",
                  "Status",
                  "Joined",
                  "Actions",
                ]}
                rows={list.map((m) => [
                  m.name,
                  m.email,
                  m.role,
                  m.status,
                  m.joined,
                  admin ? (
                    <MemberControls
                      key={m.id}
                      member={m}
                      last={
                        m.role === "Admin" &&
                        m.status === "Active" &&
                        list.filter(
                          (a) => a.role === "Admin" && a.status === "Active",
                        ).length <= 1
                      }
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
    default:
      return (
        <>
          <section className="panel">
            <h2>{user.name ?? "Profile"}</h2>
            <p>
              {user.email} {user.role}
            </p>
            <p>
              {user.workspace?.name} {user.license?.tier}
            </p>
            <p>Device allowance: {user.license?.limit ?? "Not reported"}</p>
            <a href="/account/settings">Account settings</a>
            {operator && team && <a href="/account/users">Workspace members</a>}
            {admin && <a href="/billing">Billing</a>}
            {admin && !team && <Gate />}
          </section>
        </>
      );
  }
}
function MemberControls({
  member: m,
  last,
}: {
  member: Member;
  last: boolean;
}) {
  const [role, set] = useState(m.role);
  return last ? (
    <p>Keep at least one active Admin.</p>
  ) : (
    <div className="stack">
      <label>
        New role
        <select value={role} onChange={(e) => set(e.target.value as Role)}>
          {roles.map((r) => (
            <option key={r}>{r}</option>
          ))}
        </select>
      </label>
      <Action
        label="Change role"
        disabled={role === m.role}
        confirm={`Change ${m.name} to ${role}?`}
        action={() => api.updateMemberRole(m.id, role)}
      />
      <Action
        label="Remove member"
        confirm={`Remove workspace access for ${m.name}?`}
        action={() => api.removeMember(m.id)}
      />
    </div>
  );
}
function Settings({ user }: { user: User }) {
  return (
    <>
      <Form
        label="Save profile"
        submit={(v) => api.updateProfile(v.name, v.email)}
      >
        <h2>Profile details</h2>
        <Field name="name" label="Display name" initial={user.name ?? ""} />
        <Field
          name="email"
          type="email"
          label="Email"
          initial={user.email ?? ""}
        />
      </Form>
      <Form
        label="Save password"
        submit={(v) => api.changePassword(v.current, v.password)}
      >
        <h2>Change password</h2>
        <Field name="current" type="password" label="Current password" />
        <Field
          name="password"
          type="password"
          label="New password (at least 12 characters)"
          min={12}
        />
        <Field name="confirm" type="password" label="Confirm new password" />
      </Form>
      <h2>Notifications</h2>
      <Data name="profile" load={api.getProfile}>
        {(p) => <PreferencesForm prefs={p.notifications} />}
      </Data>
    </>
  );
}
function PreferencesForm({ prefs }: { prefs: Preferences }) {
  const [current, set] = useState(prefs);
  return (
    <Form
      label="Save notifications"
      submit={() => api.updateNotifications(current)}
    >
      {(["failures", "offline", "renewal"] as const).map((key, i) => (
        <button
          type="button"
          key={key}
          role="checkbox"
          aria-checked={current[key]}
          onClick={() => set({ ...current, [key]: !current[key] })}
        >
          {["Run failures", "Offline devices", "License renewals"][i]}:{" "}
          {current[key] ? "On" : "Off"}
        </button>
      ))}
    </Form>
  );
}
