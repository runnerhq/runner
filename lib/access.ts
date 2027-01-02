import type { User } from "./api";
export const pages = {
  dashboard: "Dashboard",
  devices: "Devices",
  machines: "Machines",
  runs: "Runs",
  "settings/policy": "Policy",
  "settings/integrations": "Integrations",
  audit: "Audit",
  billing: "Billing",
  account: "Account",
  "account/settings": "Account settings",
  "account/users": "Workspace members",
  "account/users/invite": "Invite member",
  "billing/upgrade": "Change plan",
  invoices: "Invoices",
};
export function title(path: string) {
  if (/^machines\/[^/]+$/.test(path)) return "Isolated workspace";
  if (/^runs\/[^/]+$/.test(path)) return "Run details";
  if (/^invoices\/[^/]+$/.test(path)) return "Invoice";
  return Object.hasOwn(pages, path)
    ? pages[path as keyof typeof pages]
    : undefined;
}
export function permissions(user: User) {
  const tier =
    user.license?.tier === "30-day evaluation"
      ? user.license.features
      : user.license?.tier;
  const enterprise = tier === "Enterprise",
    team = enterprise || tier === "Team",
    admin = user.role === "Admin",
    operator = admin || user.role === "Operator";
  return {
    admin,
    operator,
    enterprise,
    team,
    manage: admin && team,
    operate: operator && team,
  };
}
export function denial(path: string, user: User) {
  const { admin, operator, team, enterprise } = permissions(user);
  if (!title(path)) return "unknown";
  if (
    !admin &&
    /^(billing|invoices|audit|settings\/integrations|account\/users\/invite)/.test(
      path,
    )
  )
    return "Admin";
  if (!operator && path === "account/users") return "Operator";
  if (!enterprise && path === "audit") return "Enterprise";
  if (!team && path.startsWith("account/users")) return "Team";
  return null;
}
