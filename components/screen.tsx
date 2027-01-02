import { useEffect, useRef, useState } from "react";
import useSWR from "swr";
import {
  api,
  type Frame,
  type Lease,
  type Result,
  type ScreenInput,
} from "@/lib/api";
import { Action, Gate, State } from "./ui";
import type { LiveProps } from "./live";
async function draw(
  canvas: HTMLCanvasElement,
  frame: Frame,
  current: () => boolean,
) {
  const ctx = canvas.getContext("2d");
  if (!ctx || frame.width * frame.height > 33554432) throw Error();
  if (canvas.width !== frame.width || canvas.height !== frame.height) {
    canvas.width = frame.width;
    canvas.height = frame.height;
  }
  for (const tile of frame.tiles) {
    if (!current()) return;
    if (
      tile.x < 0 ||
      tile.y < 0 ||
      tile.x + tile.w > frame.width ||
      tile.y + tile.h > frame.height
    )
      throw Error();
    const img = new Image();
    img.crossOrigin = "anonymous";
    img.src = "data:image/png;base64," + tile.png_b64;
    await img.decode();
    if (current()) ctx.drawImage(img, tile.x, tile.y, tile.w, tile.h);
  }
}
export function Screen({
  name,
  status,
  owner,
  team,
  retry,
}: LiveProps & { retry: () => void }) {
  const canvas = useRef<HTMLCanvasElement>(null),
    epoch = useRef(0),
    lease = useRef<Lease | null>(null),
    queue = useRef(Promise.resolve());
  const [visible, show] = useState(false),
    [mine, hold] = useState(false),
    [failure, fail] = useState<Result>(),
    [message, note] = useState("Waiting for a live frame…");
  const { data, mutate } = useSWR(
    ["arbitration", name],
    () => api.arbitration(name),
    { refreshInterval: 2500 },
  );
  const lock = data?.state === "ready" ? data.data : null;
  function drop() {
    lease.current = null;
    hold(false);
  }
  useEffect(() => {
    if (
      !lease.current ||
      lock?.owner !== "human" ||
      lock.generation !== lease.current.generation ||
      lock.owner_actor !== lease.current.owner_actor
    )
      drop();
  }, [lock]);
  useEffect(() => {
    owner(
      !visible
        ? "Read only"
        : mine
          ? "You have control"
          : lock?.owner === "agent"
            ? "Assistant controlling"
            : lock?.owner === "idle"
              ? "Idle"
              : "Read only",
    );
  }, [visible, mine, lock, owner]);
  useEffect(() => {
    if (!mine) return;
    const timeout = setTimeout(drop, 59000);
    return () => clearTimeout(timeout);
  }, [mine]);
  useEffect(() => {
    let chain = Promise.resolve(),
      last = "",
      pending = 0;
    function disconnect(s: string) {
      epoch.current++;
      last = "";
      drop();
      show(false);
      status(s);
      note(
        s === "Reconnecting"
          ? "Reconnecting…"
          : "Not connected. No live display is available.",
      );
      if (canvas.current) canvas.current.width = 0;
    }
    const close = api.screenStream(name, {
      status: disconnect,
      draw: (frame) => {
        const token = epoch.current;
        if (++pending > 30) {
          close();
          disconnect("Disconnected");
          return;
        }
        chain = chain
          .then(async () => {
            if (token !== epoch.current || !canvas.current) return;
            if (last && BigInt(frame.seq) <= BigInt(last)) return;
            last = frame.seq;
            await draw(canvas.current, frame, () => token === epoch.current);
            if (token === epoch.current && frame.tiles.length) {
              show(true);
              status("Connected");
            }
          })
          .catch(() => {
            close();
            disconnect("Disconnected");
          })
          .finally(() => {
            pending--;
          });
      },
    });
    return () => {
      epoch.current++;
      lease.current = null;
      close();
    };
  }, [name, status]);
  async function toggle(): Promise<Result> {
    if (!visible || !lock) return { state: "not_connected" };
    const token = epoch.current;
    const release = !!lease.current;
    if (!release && lock.owner !== "idle" && !team)
      return { state: "license_required", plan: "Team" };
    drop();
    fail(undefined);
    const r = await api.arbitration(name, release ? "hand_back" : "acquire");
    if (r.state !== "ready") return r;
    if (token !== epoch.current) return { state: "not_connected" };
    await mutate(r, false);
    if (!release) {
      if (r.data.owner !== "human") return { state: "error" };
      lease.current = r.data;
      hold(true);
      canvas.current?.focus();
    }
    return { state: "ready", data: undefined };
  }
  function send(action: ScreenInput) {
    const granted = lease.current;
    if (
      !visible ||
      !mine ||
      !granted ||
      lock?.owner !== "human" ||
      lock.generation !== granted.generation
    )
      return;
    queue.current = queue.current.then(async () => {
      if (lease.current !== granted) return;
      const r = await api.input(name, granted.generation, action);
      if (r.state !== "ready" && lease.current === granted) {
        drop();
        fail(r);
        void mutate();
      }
    });
  }
  function point(e: React.MouseEvent<HTMLCanvasElement>) {
    const c = e.currentTarget,
      b = c.getBoundingClientRect();
    return {
      x: Math.floor(((e.clientX - b.left) * c.width) / b.width),
      y: Math.floor(((e.clientY - b.top) * c.height) / b.height),
    };
  }
  return (
    <>
      <State result={data} retry={() => mutate()}>
        {(v) => (
          <div className="row">
            <Action
              key={v.generation + String(mine)}
              label={mine ? "Return control" : "Take over control"}
              disabled={
                !visible ||
                (!mine &&
                  (v.owner === "human" || (v.owner === "agent" && !team)))
              }
              confirm={
                !mine
                  ? "Take control of this screen? This interrupts any assistant currently in control."
                  : undefined
              }
              action={toggle}
            />
            {!mine && v.owner === "agent" && !team && <Gate />}
            {mine && (
              <span>
                Control lasts up to one minute. Focus the display to send input.
              </span>
            )}
          </div>
        )}
      </State>
      {failure && (
        <State result={failure} retry={retry}>
          {() => null}
        </State>
      )}
      {!visible && (
        <div className="row">
          <p role="status">{message}</p>
          <button onClick={retry}>Reconnect</button>
        </div>
      )}
      <canvas
        ref={canvas}
        hidden={!visible}
        className="live-display"
        aria-label="Live workspace screen"
        tabIndex={mine ? 0 : -1}
        onPointerDown={(e) => {
          if (!mine) return;
          e.currentTarget.focus();
          send({
            type: "click",
            ...point(e),
            button: ["left", "middle", "right"][e.button] ?? "left",
          });
        }}
        onContextMenu={(e) => {
          if (mine) e.preventDefault();
        }}
        onWheel={(e) => {
          if (mine)
            send({ type: "scroll", ...point(e), dx: e.deltaX, dy: e.deltaY });
        }}
        onKeyDown={(e) => {
          if (
            !mine ||
            e.nativeEvent.isComposing ||
            e.keyCode === 229 ||
            e.key === "Tab" ||
            e.ctrlKey ||
            e.metaKey ||
            e.altKey ||
            ["Shift", "Dead"].includes(e.key)
          )
            return;
          e.preventDefault();
          send(
            e.key.length === 1
              ? { type: "type_text", text: e.key }
              : { type: "press_key", key: e.key },
          );
        }}
      />
    </>
  );
}
