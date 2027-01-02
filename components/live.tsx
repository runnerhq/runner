import { useEffect, useRef, useState } from "react";
import type { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { api, type Machine, type Result, type User } from "@/lib/api";
import { permissions } from "@/lib/access";
import { Action, State } from "./ui";
import { Screen } from "./screen";
export type LiveProps = {
  name: string;
  status: (s: string) => void;
  owner: (s: string) => void;
  team: boolean;
};
export function Live({
  m,
  user,
  mode,
  status,
  owner,
}: { m: Machine; user: User; mode: "screen" | "terminal" } & Pick<
  LiveProps,
  "owner" | "status"
>) {
  const { operator, team } = permissions(user);
  const props = { name: m.name, status, owner, team };
  const [version, retry] = useState(0);
  const [attached, attach] = useState(false);
  return (
    <>
      <h2>
        {mode === "screen" ? "Browser and desktop" : "Sandboxed terminal"}
      </h2>
      {mode === "screen" && (
        <p className="notice">
          Full graphical control works best on Linux. macOS requires Screen
          Recording and Accessibility permissions. Windows limits background
          displays.
        </p>
      )}
      {!operator || m.state.toLowerCase() !== "running" ? (
        <>
          <p role="status">
            {!operator
              ? "Read only. Live access requires Operator or Admin permissions."
              : "Not connected. This workspace is not running."}
          </p>
          <button disabled>
            {mode === "terminal" ? "Take over terminal" : "Take over control"}
          </button>
        </>
      ) : mode === "terminal" && !attached ? (
        <>
          <p>
            Not connected. Open the sandboxed terminal to start or join a
            session.
          </p>
          <div className="row">
            <button className="btn" onClick={() => attach(true)}>
              Connect terminal
            </button>
            <button disabled>Take over terminal</button>
          </div>
        </>
      ) : mode === "terminal" ? (
        <Pty key={version} {...props} retry={() => retry((n) => n + 1)} />
      ) : (
        <Screen key={version} {...props} retry={() => retry((n) => n + 1)} />
      )}
    </>
  );
}
function Pty({
  name,
  status,
  owner,
  retry,
}: LiveProps & { retry: () => void }) {
  const container = useRef<HTMLDivElement>(null),
    term = useRef<Terminal | null>(null),
    session = useRef(""),
    held = useRef(false);
  const [size, setSize] = useState(""),
    [mine, setMine] = useState(false),
    [info, note] = useState("Connecting to terminal…"),
    [failure, fail] = useState<Result>(),
    [copied, copy] = useState("");
  function control(active: boolean) {
    held.current = active;
    setMine(active);
    owner(active ? "You have control" : "Read only");
    if (term.current) term.current.options.disableStdin = !active;
  }
  useEffect(() => {
    let disposed = false,
      close: (() => void) | undefined,
      observer: ResizeObserver | undefined,
      chain = Promise.resolve();
    function disconnect(s: string) {
      if (disposed) return;
      session.current = "";
      control(false);
      setSize("");
      status(s);
      note(
        s === "Reconnecting"
          ? "Reconnecting…"
          : "Not connected. No active terminal stream.",
      );
      term.current?.reset();
    }
    async function init() {
      const [{ Terminal }, { FitAddon }] = await Promise.all([
        import("@xterm/xterm"),
        import("@xterm/addon-fit"),
      ]);
      if (disposed || !container.current) return;
      const style = getComputedStyle(document.documentElement);
      const t = (term.current = new Terminal({
        disableStdin: true,
        screenReaderMode: true,
        fontSize: 14,
        fontFamily: "monospace",
        theme: {
          background: style.getPropertyValue("--black").trim(),
          foreground: style.getPropertyValue("--white").trim(),
        },
        scrollback: 3000,
      }));
      const fit = new FitAddon();
      t.loadAddon(fit);
      t.open(container.current);
      fit.fit();
      const send = (op: (id: string) => Promise<Result>) => {
        const id = session.current;
        if (!id || !held.current) return;
        chain = chain.then(async () => {
          if (disposed || !held.current || session.current !== id) return;
          const result = await op(id);
          if (!disposed && id === session.current && result.state !== "ready") {
            control(false);
            fail(result);
          }
        });
      };
      t.onData((data) => send((id) => api.ptyInput(name, id, data)));
      const dimensions = () => setSize(`${t.rows} rows × ${t.cols} columns`);
      t.onResize(({ cols, rows }) => {
        if (session.current) {
          dimensions();
          send((id) => api.resize(name, id, cols, rows));
        }
      });
      observer = new ResizeObserver(() => fit.fit());
      observer.observe(container.current);
      close = api.ptyStream(name, {
        cols: t.cols,
        rows: t.rows,
        status: disconnect,
        ready: (id) => {
          session.current = id;
          status("Connected");
          control(false);
          dimensions();
          note("");
          fail(undefined);
        },
        write: (bytes, reset) => {
          if (reset) t.reset();
          t.write(bytes);
        },
      });
    }
    void init().catch(() => disconnect("Disconnected"));
    return () => {
      disposed = true;
      close?.();
      observer?.disconnect();
      term.current?.dispose();
      term.current = null;
      held.current = false;
      session.current = "";
    };
  }, [name, status, owner]);
  async function toggle(): Promise<Result> {
    const id = session.current;
    if (!id) return { state: "not_connected" };
    const release = held.current;
    control(false);
    const result = await api.takeover(name, id, release);
    if (session.current !== id) return { state: "not_connected" };
    if (result.state === "ready" && !release && term.current) {
      const t = term.current;
      const sized = await api.resize(name, id, t.cols, t.rows);
      if (sized.state !== "ready" || session.current !== id) {
        await api.takeover(name, id, true);
        return sized.state === "ready" ? { state: "not_connected" } : sized;
      }
      control(true);
      t.focus();
    }
    return result;
  }
  async function copyOutput() {
    const buffer = term.current?.buffer.active;
    if (!buffer) return;
    const output = Array.from({ length: buffer.length }, (_, i) =>
      buffer.getLine(i)?.translateToString(true),
    )
      .join("\n")
      .trimEnd();
    if (!output) return copy("No output to copy.");
    try {
      await navigator.clipboard.writeText(output);
      copy("Output copied.");
    } catch {
      copy("Clipboard unavailable. Select the output to copy it manually.");
    }
  }
  return (
    <>
      <div className="row">
        <Action
          key={String(mine)}
          disabled={!size}
          label={mine ? "Release control" : "Take over terminal"}
          action={toggle}
        />
        <button disabled={!size} onClick={copyOutput}>
          Copy output
        </button>
        <span role="status">{size || info}</span>
        {!size && <button onClick={retry}>Reconnect</button>}
      </div>
      {failure && (
        <State result={failure} retry={retry}>
          {() => null}
        </State>
      )}
      <span role="status">{copied}</span>
      <div
        style={{ width: "100%", height: size ? "auto" : 0, overflow: "hidden" }}
      >
        <div ref={container} className="pty" />
      </div>
    </>
  );
}
