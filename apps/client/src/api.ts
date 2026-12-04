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

export interface Stats {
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

export function connect(host: string, code: string, viewOnly: boolean): Promise<void> {
  return invoke("connect", { host, code, viewOnly });
}

export function disconnect(): Promise<void> {
  return invoke("disconnect");
}

/** Areas of the web UI that must stay visible above the video. */
export function setOverlay(rects: Rect[]): Promise<void> {
  return invoke("set_overlay", { rects });
}

/** Picture quality: auto picks the resolution from the bandwidth; clarity
 * allows the native resolution on fast links; smooth stays at 1080p. */
export type QualityMode = "auto" | "clarity" | "smooth";

export function setQuality(mode: QualityMode): Promise<void> {
  return invoke("set_quality", { mode });
}

export function focusVideo(): Promise<void> {
  return invoke("focus_video");
}

export function onStats(f: (s: Stats) => void): Promise<UnlistenFn> {
  return listen<Stats>("stats", (e) => f(e.payload));
}

/** True while the remote computer shows a UAC prompt or the lock screen,
 * which cannot be seen or controlled remotely yet; false when video resumes. */
export function onSecureDesktop(f: (active: boolean) => void): Promise<UnlistenFn> {
  return listen<boolean>("secure-desktop", (e) => f(e.payload));
}

export function onEnded(f: (failure: Failure) => void): Promise<UnlistenFn> {
  return listen<Failure>("session-ended", (e) => f(e.payload));
}

export function asFailure(e: unknown): Failure {
  if (typeof e === "object" && e !== null && "reason" in e) return e as Failure;
  return { reason: "internal", detail: String(e) };
}
