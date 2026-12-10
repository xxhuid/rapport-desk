import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

// Contract with src-tauri/src/commands.rs. Rust never sends user-visible
// text: only reason codes (localized here) and technical details.

export type EndReason =
  | "hangup"
  | "session-lost"
  | "connection-lost"
  | "security"
  | "pairing-failed"
  | "wrong-pairing-code"
  | "agent-unreachable"
  | "unsupported-build"
  | "unsupported-platform"
  | "already-connected"
  | "internal";

export interface Failure {
  reason: EndReason;
  /** Technical detail for diagnosis (English, from the OS or a library). */
  detail: string | null;
}

/** Opaque ID of one session (32 hex digits). Every session command takes
 * it and every session event carries it (docs/stage2-client-design.md 7.2):
 * stage 2 shows one session at a time, but nothing here assumes it. */
export type SessionId = string;

export interface Stats {
  session: SessionId;
  width: number;
  height: number;
  fps: number;
  /** Round-trip time in milliseconds, null until measured. */
  rttMs: number | null;
  hardwareDecode: boolean;
}

/** A rectangle in physical pixels, relative to the window's client area. */
export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export function connect(host: string, code: string, viewOnly: boolean): Promise<SessionId> {
  return invoke("connect", { host, code, viewOnly });
}

export function disconnect(session: SessionId): Promise<void> {
  return invoke("disconnect", { session });
}

/** Areas of the web UI that must stay visible above the session's video. */
export function setOverlay(session: SessionId, rects: Rect[]): Promise<void> {
  return invoke("set_overlay", { session, rects });
}

/** Picture quality: auto picks the resolution from the bandwidth; clarity
 * allows the native resolution on fast links; smooth stays at 1080p. */
export type QualityMode = "auto" | "clarity" | "smooth";

export function setQuality(session: SessionId, mode: QualityMode): Promise<void> {
  return invoke("set_quality", { session, mode });
}

export function focusVideo(session: SessionId): Promise<void> {
  return invoke("focus_video", { session });
}

/** Statistics of one session, once a second. */
export function onStats(session: SessionId, f: (s: Stats) => void): Promise<UnlistenFn> {
  return listen<Stats>("stats", (e) => {
    if (e.payload.session === session) f(e.payload);
  });
}

/** True while the session's remote computer shows a UAC prompt or the lock
 * screen, which cannot be seen or controlled remotely yet; false when video
 * resumes. */
export function onSecureDesktop(
  session: SessionId,
  f: (active: boolean) => void,
): Promise<UnlistenFn> {
  return listen<{ session: SessionId; active: boolean }>("secure-desktop", (e) => {
    if (e.payload.session === session) f(e.payload.active);
  });
}

/** The session ended by itself (not through `disconnect`). */
export function onEnded(session: SessionId, f: (failure: Failure) => void): Promise<UnlistenFn> {
  return listen<{ session: SessionId; failure: Failure }>("session-ended", (e) => {
    if (e.payload.session === session) f(e.payload.failure);
  });
}

export function asFailure(e: unknown): Failure {
  if (typeof e === "object" && e !== null && "reason" in e) return e as Failure;
  return { reason: "internal", detail: String(e) };
}
