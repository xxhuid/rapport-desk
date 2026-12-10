import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

// Contract with src-tauri/src/commands.rs. Rust never sends user-visible
// text: only reason codes (localized here) and technical details.

/** A reason code; the UI shows `end-reason-<code>` from client.ftl. Rust
 * checks that every code it can send has a message in each language. */
export type EndReason = string;

/** The agent's key changed (docs/stage2-client-design.md 6.3). Rust keeps
 * the password for 60 s while the user decides. */
export interface IdentityPrompt {
  attempt: string;
  deviceId: string;
  oldFingerprint: string;
  newFingerprint: string;
}

export interface Failure {
  reason: EndReason;
  /** Technical detail for diagnosis (English, from the OS or a library). */
  detail: string | null;
  /** For "locked" and "server-busy"; null when not known. */
  retryAfterS: number | null;
  /** For "identity-changed". */
  identity: IdentityPrompt | null;
}

/** This computer, as its agent reports it (agent-state-<state>). */
export interface AgentStatus {
  state:
    "starting" | "not-running" | "untrusted" | "unsupported" | "connecting" | "online" | "offline";
  /** Digits only; null until the agent is registered. */
  deviceId: string | null;
  /** agent-offline-<reason>, while offline for a known reason. */
  offlineReason: string | null;
}

export type ConnectStage = "contacting" | "authenticating" | "connecting";

export interface KnownDevice {
  deviceId: string;
  /** The last login needed a verification code. */
  totp: boolean;
  lastConnectedAtS: number;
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

export interface ConnectRequest {
  deviceId: string;
  /** Handed to Rust and dropped here; never stored. */
  password: string;
  secondFactor: string | null;
  viewOnly: boolean;
}

/** Connects through the local agent; resolves once the session runs. */
export function connect(request: ConnectRequest): Promise<SessionId> {
  return invoke("connect", { request });
}

/** The user accepted a changed key: Rust connects again with the kept
 * password. */
export function confirmIdentity(attempt: string): Promise<SessionId> {
  return invoke("confirm_identity", { attempt });
}

/** The user declined a changed key: Rust wipes the kept password. */
export function cancelIdentity(attempt: string): Promise<void> {
  return invoke("cancel_identity", { attempt });
}

/** Stops the attempt in progress; `connect` then fails with "cancelled". */
export function cancelConnect(): Promise<void> {
  return invoke("cancel_connect");
}

export function agentStatus(): Promise<AgentStatus> {
  return invoke("agent_status");
}

export function onAgentStatus(f: (s: AgentStatus) => void): Promise<UnlistenFn> {
  return listen<AgentStatus>("agent-status", (e) => f(e.payload));
}

export function onProgress(f: (stage: ConnectStage) => void): Promise<UnlistenFn> {
  return listen<{ attempt: string; stage: ConnectStage }>("connect-progress", (e) =>
    f(e.payload.stage),
  );
}

export function knownDevices(): Promise<KnownDevice[]> {
  return invoke("known_devices");
}

/** Replaces a controller key that could not be read. */
export function regenerateKey(): Promise<void> {
  return invoke("regenerate_key");
}

export function buildInfo(): Promise<{ devLan: boolean }> {
  return invoke("build_info");
}

/** Stage 1 LAN development connection (dev-lan builds only). */
export function connectLan(host: string, code: string, viewOnly: boolean): Promise<SessionId> {
  return invoke("connect_lan", { host, code, viewOnly });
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
  return { reason: "internal", detail: String(e), retryAfterS: null, identity: null };
}
