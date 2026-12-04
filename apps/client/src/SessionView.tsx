import { Localized } from "@fluent/react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  disconnect,
  focusVideo,
  onEnded,
  onStats,
  setOverlay,
  setQuality,
  type Failure,
  type QualityMode,
  type Stats,
} from "./api";

interface Props {
  host: string;
  viewOnly: boolean;
  onEnded: (failure: Failure) => void;
  onClosed: () => void;
}

// The remote screen is a native child window drawn by Rust on top of this
// page (ADR 0002). Only the toolbar's rectangle is cut out of it, so the
// toolbar must report where it is whenever it moves or changes size.
export function SessionView({ host, viewOnly, onEnded: ended, onClosed }: Props) {
  const toolbar = useRef<HTMLDivElement>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [showStats, setShowStats] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [showHint, setShowHint] = useState(!viewOnly);
  const [quality, setQualityMode] = useState<QualityMode>("auto");
  const closing = useRef(false);

  useEffect(() => {
    const subs = [
      onStats(setStats),
      onEnded((f) => {
        if (!closing.current) ended(f);
      }),
    ];
    void focusVideo();
    // WebView2 may take keyboard focus when the window is activated again;
    // keys belong to the remote computer while a session is shown. Only on
    // window activation, so Ctrl+Alt+Home (keyboard back to this computer)
    // keeps working until the user returns to the window or clicks the video.
    const activation = getCurrentWindow().onFocusChanged(({ payload: focused }) => {
      if (focused) void focusVideo();
    });
    return () => {
      void activation.then((unlisten) => unlisten());
      for (const s of subs) void s.then((unlisten) => unlisten());
    };
  }, [ended]);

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
      void setOverlay([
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
  }, []);

  const toggleFullscreen = async () => {
    const w = getCurrentWindow();
    await w.setFullscreen(!(await w.isFullscreen()));
    setFullscreen(await w.isFullscreen());
    void focusVideo();
  };

  const cycleQuality = () => {
    const next: Record<QualityMode, QualityMode> = {
      auto: "clarity",
      clarity: "smooth",
      smooth: "auto",
    };
    const mode = next[quality];
    setQualityMode(mode);
    void setQuality(mode);
    void focusVideo();
  };

  const hangUp = async () => {
    closing.current = true;
    const w = getCurrentWindow();
    if (await w.isFullscreen()) await w.setFullscreen(false);
    await disconnect();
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
            void focusVideo();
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
      </div>
    </div>
  );
}
