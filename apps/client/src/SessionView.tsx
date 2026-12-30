import { Localized, useLocalization } from "@fluent/react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  disconnect,
  focusVideo,
  onEnded,
  onInputHeld,
  onRecovering,
  onSecureDesktop,
  onStats,
  setOverlay,
  setQuality,
  type Failure,
  type PathView,
  type QualityMode,
  type SessionId,
  type Stats,
} from "./api";

interface Props {
  session: SessionId;
  host: string;
  viewOnly: boolean;
  onEnded: (failure: Failure) => void;
  onClosed: () => void;
}

// The remote screen is a native child window drawn by Rust on top of this
// page (ADR 0002). Only the toolbar's rectangle is cut out of it, so the
// toolbar must report where it is whenever it moves or changes size.
/** "LAN", "Direct · IPv4", "Relay · US West · TLS". */
function PathLabel({ path }: { path: PathView }) {
  const { l10n } = useLocalization();
  if (path.kind !== "relay") {
    return (
      <Localized id={`path-${path.kind}`}>
        <span className="path" />
      </Localized>
    );
  }
  // An unknown region code is shown as it is.
  const region = path.region ? l10n.getString(`region-${path.region}`, null, path.region) : "";
  return (
    <Localized
      id={region ? "path-relay" : "path-relay-no-region"}
      vars={{ region, transport: path.transport ?? "udp" }}
    >
      <span className="path" />
    </Localized>
  );
}

export function SessionView({ session, host, viewOnly, onEnded: ended, onClosed }: Props) {
  const toolbar = useRef<HTMLDivElement>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [showStats, setShowStats] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [showHint, setShowHint] = useState(!viewOnly);
  const [quality, setQualityMode] = useState<QualityMode>("auto");
  const [secureDesktop, setSecureDesktop] = useState(false);
  const [recovering, setRecovering] = useState<number | null>(null);
  const [inputHeld, setInputHeld] = useState(false);
  const closing = useRef(false);

  useEffect(() => {
    const subs = [
      onStats(session, setStats),
      onSecureDesktop(session, setSecureDesktop),
      onRecovering(session, setRecovering),
      onInputHeld(session, setInputHeld),
      onEnded(session, (f) => {
        if (!closing.current) ended(f);
      }),
    ];
    // Window activation and focus taken by WebView2 are handled in Rust
    // (video.rs), which also honours Ctrl+Alt+Home.
    void focusVideo(session);
    return () => {
      for (const s of subs) void s.then((unlisten) => unlisten());
    };
  }, [session, ended]);

  useEffect(() => {
    if (!showHint) return;
    const t = window.setTimeout(() => setShowHint(false), 8000);
    return () => window.clearTimeout(t);
  }, [showHint]);

  useLayoutEffect(() => {
    const el = toolbar.current;
    if (!el) return;
    const report = () => {
      const r = el.getBoundingClientRect();
      const k = window.devicePixelRatio;
      void setOverlay(session, [
        {
          x: Math.floor(r.left * k),
          y: Math.floor(r.top * k),
          width: Math.ceil(r.width * k),
          height: Math.ceil(r.height * k),
        },
      ]);
    };
    report();
    const ro = new ResizeObserver(report);
    ro.observe(el);
    window.addEventListener("resize", report);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", report);
    };
  }, [session]);

  const toggleFullscreen = async () => {
    const w = getCurrentWindow();
    await w.setFullscreen(!(await w.isFullscreen()));
    setFullscreen(await w.isFullscreen());
    void focusVideo(session);
  };

  const cycleQuality = () => {
    const next: Record<QualityMode, QualityMode> = {
      auto: "clarity",
      clarity: "smooth",
      smooth: "auto",
    };
    const mode = next[quality];
    setQualityMode(mode);
    void setQuality(session, mode);
    void focusVideo(session);
  };

  const hangUp = async () => {
    closing.current = true;
    const w = getCurrentWindow();
    if (await w.isFullscreen()) await w.setFullscreen(false);
    await disconnect(session);
    onClosed();
  };

  return (
    <div className="session">
      <div className="toolbar" ref={toolbar}>
        <span className="host mono">{host}</span>
        {viewOnly && (
          <Localized id="toolbar-view-only">
            <span className="badge" />
          </Localized>
        )}
        {showHint && (
          <Localized id="toolbar-keyboard-hint">
            <span className="hint" />
          </Localized>
        )}
        {stats?.path && <PathLabel path={stats.path} />}
        {showStats &&
          (stats ? (
            <Localized
              id="stats-summary"
              vars={{
                // Strings, so Fluent does not add digit grouping ("1,920").
                width: String(stats.width),
                height: String(stats.height),
                fps: Math.round(stats.fps),
                rtt: stats.rttMs ?? "none",
                loss: stats.path ? stats.path.lossPermille / 10 : "none",
                decoder: stats.hardwareDecode ? "hw" : "sw",
              }}
            >
              <span className="stats" />
            </Localized>
          ) : (
            <Localized id="stats-waiting">
              <span className="stats" />
            </Localized>
          ))}
        <button
          className={showStats ? "toggle on" : "toggle"}
          onClick={() => {
            setShowStats(!showStats);
            void focusVideo(session);
          }}
        >
          <Localized id="toolbar-stats">
            <span />
          </Localized>
        </button>
        <Localized id="toolbar-quality" vars={{ mode: quality }} attrs={{ title: true }}>
          <button onClick={cycleQuality} />
        </Localized>
        <button onClick={() => void toggleFullscreen()}>
          <Localized id={fullscreen ? "toolbar-exit-fullscreen" : "toolbar-fullscreen"}>
            <span />
          </Localized>
        </button>
        <button className="danger" onClick={() => void hangUp()}>
          <Localized id="disconnect-button">
            <span />
          </Localized>
        </button>
        {recovering !== null && (
          <Localized id="notice-recovering" vars={{ seconds: recovering }}>
            <div className="notice" role="status" />
          </Localized>
        )}
        {inputHeld && !viewOnly && recovering === null && (
          <Localized id="notice-input-held">
            <div className="notice" role="status" />
          </Localized>
        )}
        {secureDesktop && recovering === null && (
          <Localized id="notice-secure-desktop">
            <div className="notice" role="status" />
          </Localized>
        )}
      </div>
    </div>
  );
}
