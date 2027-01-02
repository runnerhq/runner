"use client";
import { useState } from "react";
import { teamPrice } from "@/lib/pricing";
const plans = ["Individual", "Team Starter", "Team", "Enterprise"];
const features: {
  name: string;
  included: [boolean, boolean, boolean, boolean];
}[] = [
  { name: "Unlimited builds and tests", included: [true, true, true, true] },
  { name: "Basic device network", included: [true, true, true, true] },
  {
    name: "Single-user terminal, browser and desktop",
    included: [true, true, true, true],
  },
  { name: "Parallel task groups", included: [true, true, true, true] },
  {
    name: "Shared takeover and team roles",
    included: [false, false, true, true],
  },
  { name: "Central control panel", included: [false, false, true, true] },
  { name: "Roles and permissions", included: [false, false, true, true] },
  { name: "Usage policies and quotas", included: [false, false, true, true] },
  {
    name: "Cost tracking by team or project",
    included: [false, false, true, true],
  },
  { name: "Shared setup templates", included: [false, false, true, true] },
  { name: "Offline license keys", included: [false, false, true, true] },
  { name: "Standard support", included: [false, false, true, true] },
  { name: "Automatic backup hub", included: [false, false, false, true] },
  { name: "Company single sign-in", included: [false, false, false, true] },
  {
    name: "Tamper-evident audit trail (including takeover records)",
    included: [false, false, false, true],
  },
  {
    name: "Offline keys for disconnected networks and perpetual use",
    included: [false, false, false, true],
  },
  { name: "Multi-team controls", included: [false, false, false, true] },
  { name: "Dedicated onboarding", included: [false, false, false, true] },
  { name: "Priority support", included: [false, false, false, true] },
];
const money = (value: number) =>
  value.toLocaleString("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: Number.isInteger(value) ? 0 : 2,
  });
export function Counting() {
  return (
    <p>
      Each connected computer counts as one device, including the coordinator
      that assigns work. Windows and WSL2 on the same laptop count once.
      Removing a retired computer frees its slot immediately. Jobs and isolated
      workspaces are unlimited.
    </p>
  );
}
export function Pricing({ upgrade = false }: { upgrade?: boolean }) {
  const [annual, set] = useState(false),
    [input, change] = useState("10");
  const count = Number(input),
    total = teamPrice(count, annual),
    period = annual ? "year" : "month";
  return (
    <div className="stack">
      <p>
        Every plan includes unlimited builds, tests, and single-user terminal,
        browser, and desktop access on your own hardware. Parallel automated
        tasks are included. Shared takeover and team roles require Team or
        Enterprise. Tamper-evident takeover audit records require Enterprise.
        Runner charges no per-minute fees. You pay your hardware or cloud
        provider directly.
      </p>
      <div className="cols plans">
        {[
          "Free forever for solo developers, students and hobbyists. Up to five personal computers, no card or expiration. Run locally, connect a private network and use the basic local view offline without usage tracking.",
          "Free core features for companies evaluating the software on up to five devices. Run jobs and connect devices without central controls or priority support.",
          "For 6 to 50 devices, or smaller teams that need permissions. Includes Starter plus central controls, policies, cost tracking, templates, offline keys and standard support.",
          "A flat annual license based on device count for 51 or more devices with no upper limit, or smaller teams needing extra controls. Includes Team plus the Enterprise features below. Invoices and purchase orders supported.",
        ].map((p, i) => (
          <div key={p}>
            <h3>{plans[i]}</h3>
            <p className="text-2xl font-semibold">
              {i < 2
                ? "$0"
                : i === 2
                  ? annual
                    ? "From $180 per year"
                    : "From $19 per month"
                  : "Custom annual quote"}
            </p>
            <p>{p}</p>
            <a href={i ? "/schedule" : "/docs"}>
              {i === 0
                ? "Read getting started"
                : i === 1
                  ? "Request 30-day evaluation"
                  : "Schedule a call"}
            </a>
          </div>
        ))}
      </div>
      <section className="panel calculator">
        <div className="stack">
          <h2>Team calculator</h2>
          <div className="row">
            {["Monthly", "Annual"].map((v, i) => (
              <button
                key={v}
                aria-pressed={annual === !!i}
                onClick={() => set(!!i)}
              >
                {v}
              </button>
            ))}
          </div>
          <strong className="success">Save 20 percent annually</strong>
          <label>
            Number of devices
            <input
              type="number"
              min="1"
              value={input}
              onChange={(e) => change(e.target.value)}
            />
          </label>
          <input
            aria-label="Team devices"
            type="range"
            min="1"
            max="50"
            value={Math.min(count, 50)}
            onChange={(e) => change(e.target.value)}
          />
        </div>
        <div className="total stack" aria-live="polite">
          {total ? (
            <>
              <div>
                <strong className="price">{money(total)}</strong> per {period}
              </div>
              {count >= 1 && count <= 5 && (
                <p>
                  Core features are free ($0) for up to 5 devices. This Team
                  price adds central controls, roles, and shared takeover.
                </p>
              )}
              <p>
                {money(total / count)} per device per {period}.
                {annual &&
                  ` Equivalent to ${money(total / 12)} per month overall.`}
              </p>
            </>
          ) : count > 50 ? (
            <p>Enterprise pricing applies to 51 or more devices.</p>
          ) : (
            <p>Enter a whole number of at least one.</p>
          )}
          <a className="btn" href="/schedule">
            Schedule a call
          </a>
        </div>
      </section>
      <p>
        Monthly covers 10 devices for $19. Devices 11 through 25 add $4 each,
        then $3 each through 50. Annual covers 10 for $180, then $38.40 and
        $28.80 each per year in the same ranges.
      </p>
      <Counting />
      {upgrade && (
        <strong>
          Connect a payment service to complete online upgrades.{" "}
          <a href="/schedule">
            Schedule a call for setup, evaluations or quotes
          </a>
          .
        </strong>
      )}
      <h2>Compare plans</h2>
      <p>
        All plans support Linux, macOS and Windows. Both free plans exclude
        central controls, roles and all other paid features below.
      </p>
      <table>
        <thead>
          <tr>
            <th>Feature</th>
            {plans.map((p) => (
              <th key={p}>{p}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {features.map((feature) => (
            <tr key={feature.name}>
              <th scope="row">{feature.name}</th>
              {plans.map((plan, i) => (
                <td key={plan} data-label={plan}>
                  {feature.included[i] ? "Included" : "Not included"}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      <h2>Try the full controls</h2>
      <p>
        Request a 30-day Team or Enterprise evaluation for up to 15 devices.
        Without renewal, you return to the five-device core tier. Running jobs
        continue and records stay intact.
      </p>
      <a href="/schedule">Request an evaluation</a>
    </div>
  );
}
