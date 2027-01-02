import test from "node:test";
import assert from "node:assert/strict";
import { denial, permissions, pages } from "./access.ts";
test("role and license matrix", () => {
  for (const role of ["Viewer", "Operator", "Admin"])
    for (const tier of [
      "Individual Free",
      "Team Starter Free",
      "Team",
      "Enterprise",
      undefined,
    ]) {
      const user = { role, license: tier ? { tier } : undefined };
      const admin = role === "Admin",
        paid = ["Team", "Enterprise"].includes(tier);
      assert.equal(permissions(user).operate, paid && role !== "Viewer");
      assert.equal(permissions(user).manage, paid && admin);
      for (const route of [
        ...Object.keys(pages),
        "machines/name",
        "runs/id",
        "invoices/id",
      ]) {
        const allowed =
          [
            "account",
            "account/settings",
            "devices",
            "machines",
            "machines/name",
            "dashboard",
            "runs",
            "runs/id",
            "settings/policy",
          ].includes(route) ||
          (route === "audit" && admin && tier === "Enterprise") ||
          (route === "account/users" && role !== "Viewer" && paid) ||
          (route === "account/users/invite" && paid && admin) ||
          (admin &&
            [
              "settings/integrations",
              "invoices",
              "invoices/id",
              "billing",
              "billing/upgrade",
            ].includes(route));
        assert.equal(!denial(route, user), allowed, route);
      }
    }
});
