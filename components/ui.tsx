"use client";
import { useState, useRef, type ReactNode } from "react";
import useSWR, { useSWRConfig } from "swr";
import type { Result } from "@/lib/api";
export function Offline({
  message = "Not connected. This service is unavailable.",
  href = "/docs",
  linkLabel = "Read the setup guide",
}: {
  message?: string;
  href?: string;
  linkLabel?: string;
} = {}) {
  return (
    <p className="notice">
      {message} <a href={href}>{linkLabel}</a>.
    </p>
  );
}
export function Gate({ plan = "Team" }: { plan?: string }) {
  return (
    <p>
      This feature requires a verified {plan} license.{" "}
      <a href="/billing/upgrade">Review plans</a>.
    </p>
  );
}
export function State<T>({
  result,
  retry,
  empty = "No records yet.",
  children,
}: {
  result?: Result<T>;
  retry: () => void;
  empty?: ReactNode;
  children: (data: T) => ReactNode;
}) {
  if (result?.state === "ready") return children(result.data);
  return (
    <div role="status">
      {result?.state === "error" ? (
        <>
          The request could not be completed.{" "}
          <button onClick={retry} type="button">
            Retry
          </button>
        </>
      ) : result?.state === "empty" ? (
        empty
      ) : result?.state === "license_required" ? (
        <Gate plan={result.plan} />
      ) : result?.state === "forbidden_role" ? (
        `Requires the ${result.role} role.`
      ) : result?.state === "not_connected" ? (
        <Offline />
      ) : result?.state === "unauthenticated" ? (
        "Sign in to continue."
      ) : (
        "Loading…"
      )}
    </div>
  );
}
export function Data<T>({
  name,
  load,
  children,
  empty,
}: {
  name: string;
  load: () => Promise<Result<T>>;
  children: (data: T) => ReactNode;
  empty?: ReactNode;
}) {
  const { data, mutate, error } = useSWR(name, load);
  return (
    <State
      result={error ? { state: "error" } : data}
      retry={() => mutate()}
      empty={empty}
    >
      {children}
    </State>
  );
}
export function useAction() {
  const [result, set] = useState<Result>();
  const { mutate } = useSWRConfig();
  async function run(action: () => Promise<Result>) {
    set({ state: "loading" });
    try {
      const r = await action();
      set(r);
      if (r.state === "ready") void mutate(() => true);
    } catch {
      set({ state: "error" });
    }
  }
  return { result, run, pending: result?.state === "loading" };
}
export function Action({
  label,
  confirm,
  action,
  disabled = false,
}: {
  label: string;
  confirm?: string;
  action: () => Promise<Result>;
  disabled?: boolean;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const { result, run, pending } = useAction();
  const begin = () => {
    if (!disabled && !pending)
      return confirm ? dialog.current?.showModal() : run(action);
  };
  return (
    <div>
      <button type="button" disabled={disabled || pending} onClick={begin}>
        {label}
      </button>
      {confirm && (
        <dialog ref={dialog} aria-label={label}>
          <div className="stack">
            <h3>{label}</h3>
            <p>{confirm}</p>
            <div className="row">
              <button
                type="button"
                autoFocus
                onClick={() => dialog.current?.close()}
              >
                Go back
              </button>
              <button
                type="button"
                className="btn"
                disabled={disabled || pending}
                onClick={() => {
                  dialog.current?.close();
                  run(action);
                }}
              >
                Confirm
              </button>
            </div>
          </div>
        </dialog>
      )}
      {result && (
        <State result={result} retry={begin}>
          {() => <p role="status">Request accepted.</p>}
        </State>
      )}
    </div>
  );
}
export type Values = Record<string, string>;
export function Form({
  children,
  label,
  submit,
  success = "Saved.",
  disabled = false,
}: {
  children: ReactNode;
  label: string;
  submit: (values: Values, form: HTMLFormElement) => Promise<Result>;
  success?: string;
  disabled?: boolean;
}) {
  const { result, run, pending } = useAction();
  const ref = useRef<HTMLFormElement>(null);
  const [errors, set] = useState<Record<string, string>>({});
  return (
    <form
      method="post"
      noValidate
      ref={ref}
      onSubmit={(e) => {
        e.preventDefault();
        if (disabled || pending) return;
        const form = e.currentTarget;
        const values: Values = {};
        const issues: Values = {};
        for (const el of Array.from(form.elements)) {
          if (
            !(
              el instanceof HTMLInputElement ||
              el instanceof HTMLSelectElement ||
              el instanceof HTMLTextAreaElement
            ) ||
            !el.name ||
            el.disabled
          )
            continue;
          const value = el.dataset.secret ? el.value : el.value.trim();
          values[el.name] = value;
          if (el.required && !value)
            issues[el.name] = "This field is required.";
          else if (el.name === "confirm" && value !== values.password)
            issues.confirm = "Passwords must match.";
          else if (
            "minLength" in el &&
            el.minLength > 0 &&
            value.length < el.minLength
          )
            issues[el.name] = `Use at least ${el.minLength} characters.`;
          else if (!el.validity.valid)
            issues[el.name] =
              el.type === "email"
                ? "Enter a valid email address."
                : el.validationMessage;
          else if (
            el.name === "domains" &&
            value &&
            value
              .split(",")
              .some(
                (v) =>
                  !/^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(
                    v.trim(),
                  ),
              )
          )
            issues.domains = "Enter domain names separated by commas.";
        }
        set(issues);
        const first = Object.keys(issues)[0];
        if (first) {
          (form.elements.namedItem(first) as HTMLElement)?.focus();
          return;
        }
        run(async () => {
          try {
            return await submit(values, form);
          } finally {
            form
              .querySelectorAll<HTMLInputElement>(
                "[data-secret],input[type=file]",
              )
              .forEach((el) => (el.value = ""));
          }
        });
      }}
    >
      <Errors.Provider value={errors}>{children}</Errors.Provider>
      <button className="btn" disabled={pending || disabled}>
        {label}
      </button>
      <div aria-live="polite">
        {result && (
          <State result={result} retry={() => ref.current?.requestSubmit()}>
            {() => <p className="success">{success}</p>}
          </State>
        )}
      </div>
    </form>
  );
}
import { createContext, useContext } from "react";
const Errors = createContext<Values>({});
export function Field({
  name,
  label,
  type = "text",
  optional = false,
  options,
  initial,
  min,
  disabled = false,
  accept,
}: {
  name: string;
  label: string;
  type?: string;
  optional?: boolean;
  options?: string[];
  initial?: string | number;
  min?: number;
  disabled?: boolean;
  accept?: string;
}) {
  const [show, set] = useState(false);
  const error = useContext(Errors)[name];
  const secret = type === "password";
  const props = {
    name,
    required: !optional,
    disabled,
    defaultValue: initial,
    "aria-invalid": !!error,
  };
  return (
    <div className="w-full">
      <label>
        {label}
        {options ? (
          <select {...props}>
            {options.map((o) => (
              <option key={o}>{o}</option>
            ))}
          </select>
        ) : (
          <input
            {...props}
            data-secret={secret ? "true" : undefined}
            type={secret && show ? "text" : type}
            autoComplete={secret ? "off" : undefined}
            minLength={secret ? min : undefined}
            min={type === "number" ? min : undefined}
            accept={accept}
          />
        )}{" "}
        {error && (
          <span className="notice" role="alert">
            {error}
          </span>
        )}
      </label>
      {secret && ["password", "confirm", "current"].includes(name) && (
        <button type="button" className="plain" onClick={() => set(!show)}>
          {show ? "Hide" : "Show"}
        </button>
      )}
    </div>
  );
}
export function Table({
  labels,
  rows,
}: {
  labels: string[];
  rows: ReactNode[][];
}) {
  return (
    <table>
      <thead>
        <tr>
          {labels.map((l) => (
            <th key={l}>{l}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => (
          <tr key={i}>
            {row.map((v, j) => (
              <td key={labels[j]} data-label={labels[j]}>
                {v ?? "Not reported"}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
export function Filter({
  label,
  value,
  set,
  options,
}: {
  label: string;
  value: string;
  set: (v: string) => void;
  options?: string[];
}) {
  return (
    <label>
      {label}
      {options ? (
        <select value={value} onChange={(e) => set(e.target.value)}>
          <option value="">All</option>
          {options.map((o) => (
            <option key={o}>{o}</option>
          ))}
        </select>
      ) : (
        <input value={value} onChange={(e) => set(e.target.value)} />
      )}
    </label>
  );
}
