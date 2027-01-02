"use client";
import { useState } from "react";
export const repo = "https://github.com/runnerhq/runner";
export function Theme() {
  return (
    <button
      className="plain theme"
      onClick={() => {
        const el = document.documentElement;
        const next = el.dataset.theme === "dark" ? "light" : "dark";
        el.dataset.theme = next;
        document.cookie = `appearance=${next}; Path=/; Max-Age=31536000; SameSite=Lax`;
      }}
    >
      <span>Dark mode</span>
      <span>Light mode</span>
    </button>
  );
}
export function Brand() {
  return (
    <a className="brand" href="/">
      Runner
    </a>
  );
}
export function Site({
  children,
  home = false,
}: {
  children: React.ReactNode;
  home?: boolean;
}) {
  const [open, set] = useState(false);
  return (
    <>
      <header className={home ? "sun" : ""}>
        <div className="wrap bar">
          <Brand />
          <nav className={open ? "open" : ""}>
            <a href="/product">Product</a>
            <a href="/use-cases">Use cases</a>
            <a href="/pricing">Pricing</a>
            <a href="/docs">Docs</a>
            <a href={repo}>GitHub</a>
            <a className="mobile" href="/login">
              Sign in
            </a>
            <a className="mobile" href="/schedule">
              Schedule a call
            </a>
          </nav>
          <div className="actions">
            <Theme />
            <a className="desktop" href="/login">
              Sign in
            </a>
            <a className="btn desktop" href="/schedule">
              Schedule a call
            </a>
            <button
              className="mobile"
              aria-expanded={open}
              onClick={() => set(!open)}
            >
              {open ? "Close" : "Menu"}
            </button>
          </div>
        </div>
      </header>
      <main>{children}</main>
      <footer>
        <div className="wrap flex flex-wrap justify-between gap-8">
          <Brand />
          <div className="links">
            <a href="/product">Product</a>
            <a href="/use-cases">Use cases</a>
            <a href="/pricing">Pricing</a>
            <a href="/security">Security</a>
          </div>
          <div className="links">
            <a href="/docs">Docs</a>
            <a href="/faq">FAQ</a>
            <a href={repo}>GitHub</a>
            <a href={repo + "/releases"}>Releases</a>
          </div>
          <div className="links">
            <a href="/about">About</a>
            <a href="/support">Support</a>
            <a href="/schedule">Schedule a call</a>
          </div>
          <div className="links">
            <a href="/privacy">Privacy</a>
            <a href="/terms">Terms</a>
          </div>
        </div>
      </footer>
    </>
  );
}
