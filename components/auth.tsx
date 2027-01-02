"use client";
import { api, connected } from "@/lib/api";
import { useState } from "react";
import useSWR from "swr";
import { Brand, Theme } from "./site";
import { Action, Field, Form, Offline } from "./ui";
export function Auth({ path }: { path: string }) {
  const login = path === "login",
    register = path === "register";
  const offlineMessage = login
    ? "Connect a Runner backend to sign in."
    : register
      ? "Connect a Runner backend to create an account."
      : "Connect a Runner backend to reset your password.";
  const [team, set] = useState(false);
  const { data } = useSWR(login ? "capabilities" : null, api.capabilities);
  return (
    <>
      <header>
        <div className="wrap bar">
          <Brand />
          <Theme />
        </div>
      </header>
      <main className="reading max-w-xl">
        <h1 className="text-5xl">
          {login
            ? "Sign in"
            : register
              ? "Create an account"
              : "Reset your password"}
        </h1>
        {!connected && (
          <Offline
            message={offlineMessage}
            href="/docs#connect-the-web-app"
            linkLabel="Connect the web app"
          />
        )}
        <Form
          label={
            login ? "Sign in" : register ? "Create account" : "Send reset link"
          }
          success={
            login || register
              ? "Request accepted."
              : "If an account exists for that email, reset instructions will be sent."
          }
          submit={async (v) => {
            const response = await (login
              ? api.login(v.email, v.password)
              : register
                ? api.register({
                    name: v.name,
                    email: v.email,
                    password: v.password,
                    type: team ? "Team Starter" : "Individual",
                    workspace: v.workspace,
                  })
                : api.requestPasswordReset(v.email));
            if (response.state === "ready" && (login || register))
              location.assign("/dashboard");
            return response;
          }}
        >
          {register && (
            <>
              <h2>Choose your workspace</h2>
              {[
                "Individual (Free, up to 5 personal devices)",
                "Team Starter (Free, up to 5 company devices, core features only)",
              ].map((s, i) => (
                <button
                  key={s}
                  type="button"
                  aria-pressed={team === !!i}
                  onClick={() => set(!!i)}
                >
                  {s}
                </button>
              ))}
              <Field name="name" label="Full name" />
              <Field
                name="workspace"
                label={team ? "Workspace name" : "Workspace name (optional)"}
                optional={!team}
              />
            </>
          )}
          <Field name="email" type="email" label="Email" />
          {(login || register) && (
            <Field
              type="password"
              name="password"
              label={
                register ? "Password (at least 12 characters)" : "Password"
              }
              min={register ? 12 : undefined}
            />
          )}
          {register && (
            <>
              <Field name="confirm" type="password" label="Confirm password" />
              <p>
                No credit card required. Software runs on computers and servers
                you already own.
              </p>
              <p>
                Read our <a href="/privacy">privacy statement</a> and{" "}
                <a href="/terms">terms</a>.
              </p>
            </>
          )}
        </Form>
        {login && data?.state === "ready" && data.data.sso && (
          <Action
            label="Sign in with your company account"
            action={api.companyLogin}
          />
        )}
        <div className="row">
          {login ? (
            <>
              <a href="/register">Create an account</a>
              <a href="/forgot-password">Forgot password</a>
            </>
          ) : (
            <a href="/login">Back to sign in</a>
          )}
          <a href="/">Back to home</a>
        </div>
      </main>
    </>
  );
}
