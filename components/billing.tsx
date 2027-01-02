import { api, type User } from "@/lib/api";
import { permissions } from "@/lib/access";
import { Pricing, Counting } from "./pricing";
import { Action, Form, Field, Data, Gate, Table } from "./ui";
export function download(blob: Blob, name: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
export function Billing({ path, user }: { path: string; user: User }) {
  const plan = user.license;
  if (path === "billing/upgrade") return <Pricing upgrade />;
  if (path === "invoices")
    return (
      <Data name="invoices" load={api.listInvoices} empty="No invoices yet.">
        {(list) => (
          <Table
            labels={["Invoice", "Date", "Plan", "Devices", "Amount", "Status"]}
            rows={list.map((i) => [
              <a key={i.id} href={"/invoices/" + encodeURIComponent(i.id)}>
                {i.number}
              </a>,
              i.date,
              i.plan,
              i.devices,
              i.amount,
              i.status,
            ])}
          />
        )}
      </Data>
    );
  if (path.startsWith("invoices/"))
    return (
      <Data name={path} load={() => api.getInvoice(path.slice(9))}>
        {(i) => (
          <>
            <h2>{i.number}</h2>
            <p>
              {i.date} · {i.plan} for {i.devices} devices
            </p>
            <Table
              labels={["Description", "Amount"]}
              rows={i.items.map((r) => [r.label, r.amount])}
            />
            <strong>
              {i.amount} {i.status}
            </strong>
            <div className="row">
              <button onClick={() => window.print()}>Print</button>
              {i.receipt && (
                <button onClick={() => download(i.receipt!, "receipt.pdf")}>
                  Download receipt
                </button>
              )}
            </div>
          </>
        )}
      </Data>
    );
  return (
    <>
      <section className="panel">
        <h2>{plan?.tier ?? "Plan not reported"}</h2>
        <p>
          Billing cycle: {plan?.cycle ?? "Not reported"}. Renewal or expiration:{" "}
          {plan?.renewal ?? plan?.expires ?? "Not reported"}.
        </p>
        <p>
          Devices: {plan?.used ?? "Not reported"} of{" "}
          {plan?.limit ?? "unreported limit"}
        </p>
        <p>
          Software licenses only, on computers you supply. Runner charges no
          per-minute fees.
        </p>
        <Counting />
        <div className="row">
          <a href="/billing/upgrade">Change plan or device count</a>
          <a href="/invoices">View invoices</a>
        </div>
      </section>
      <h2>Offline license</h2>
      {permissions(user).team ? (
        <>
          <Data name="license" load={api.getLicenseStatus}>
            {(l) => (
              <>
                <p>
                  {l.tier}: {l.limit} devices. Validity: {l.validUntil}.{" "}
                  {l.status}
                </p>
                {l.status !== "No license uploaded" && (
                  <Action
                    label="Remove license key"
                    confirm="Return to the five-device core limit? Running jobs continue and records are kept."
                    action={api.clearOfflineLicense}
                  />
                )}
              </>
            )}
          </Data>
          <Form
            label="Upload license"
            submit={(_, form) =>
              api.uploadOfflineLicense(
                (form.elements.namedItem("license") as HTMLInputElement)
                  .files![0],
              )
            }
          >
            <Field
              name="license"
              label="License file"
              type="file"
              accept=".lic,.txt,text/plain"
            />
          </Form>
        </>
      ) : (
        <Gate />
      )}
    </>
  );
}
