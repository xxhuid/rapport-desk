import { Localized, useLocalization } from "@fluent/react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  asFailure,
  buildInfo,
  cancelConnect,
  cancelIdentity,
  confirmIdentity,
  connect,
  knownDevices,
  onProgress,
  regenerateKey,
  type ConnectStage,
  type Failure,
  type KnownDevice,
  type SessionId,
} from "./api";
import { checkDeviceId, compact, formatDeviceId } from "./deviceId";
import { FailureText } from "./FailureText";
import { IdentityDialog } from "./IdentityDialog";
import { LanForm } from "./LanForm";
import { LanguagePicker } from "./LanguagePicker";
import { ThisDevice } from "./ThisDevice";

interface Props {
  onConnected: (session: SessionId, label: string, viewOnly: boolean) => void;
  /** Only the dev-lan form ends on the separate failure page. */
  onFailed: (failure: Failure) => void;
  /** Opens this computer's remote access settings. */
  onOpenSettings: () => void;
}

/** Failures that point at the code field (docs/stage2-client-design.md
 * 6.2): open it. */
const CODE_REASONS = new Set(["second-factor-needed", "second-factor-rejected", "bad-code-format"]);

// The password is handed to Rust on submit and cleared here right away;
// it is never kept between attempts (AGENTS.md: the UI touches no secrets).
export function ConnectPage({ onConnected, onFailed, onOpenSettings }: Props) {
  const { l10n } = useLocalization();
  const [devLan, setDevLan] = useState(false);
  const [lanMode, setLanMode] = useState(false);
  const [deviceId, setDeviceId] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [showCode, setShowCode] = useState(false);
  const [viewOnly, setViewOnly] = useState(false);
  const [known, setKnown] = useState<KnownDevice[]>([]);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<ConnectStage | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const passwordField = useRef<HTMLInputElement>(null);

  useEffect(() => {
    void buildInfo().then((b) => setDevLan(b.devLan));
    void knownDevices()
      .then(setKnown)
      .catch(() => setKnown([]));
    const sub = onProgress(setStage);
    return () => void sub.then((unlisten) => unlisten());
  }, []);

  const idCheck = checkDeviceId(deviceId);
  const digits = compact(deviceId);

  // A device that needed a code last time opens the field.
  const codeOpen = showCode || known.some((k) => k.deviceId === digits && k.totp);

  const finish = (run: Promise<SessionId>) => {
    setBusy(true);
    setFailure(null);
    setStage(null);
    run
      .then((session) => onConnected(session, formatDeviceId(digits), viewOnly))
      .catch((err: unknown) => {
        const f = asFailure(err);
        if (f.reason === "cancelled") return;
        setFailure(f);
        if (CODE_REASONS.has(f.reason)) setShowCode(true);
        if (f.reason === "wrong-password") passwordField.current?.focus();
      })
      .finally(() => {
        setBusy(false);
        setStage(null);
      });
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const request = {
      deviceId: digits,
      password,
      secondFactor: codeOpen && code.trim() !== "" ? code.trim() : null,
      viewOnly,
    };
    // Rust has it now; nothing is kept here.
    setPassword("");
    setCode("");
    finish(connect(request));
  };

  const identity = failure?.identity ?? null;

  if (lanMode) {
    return (
      <Page devLan={devLan} lanMode={lanMode} setLanMode={setLanMode}>
        <LanForm onConnected={onConnected} onFailed={onFailed} />
      </Page>
    );
  }

  return (
    <Page devLan={devLan} lanMode={lanMode} setLanMode={setLanMode}>
      <ThisDevice onOpenSettings={onOpenSettings} />
      <form className="card" onSubmit={submit}>
        <Localized id="connect-title">
          <h2 />
        </Localized>
        <label className="field">
          <Localized id="device-id-label">
            <span />
          </Localized>
          <input
            value={deviceId}
            onChange={(e) => setDeviceId(formatDeviceId(e.target.value))}
            placeholder={l10n.getString("connect-device-id-placeholder")}
            list="known-devices"
            inputMode="numeric"
            autoFocus
            required
            spellCheck={false}
            className="mono"
            aria-invalid={idCheck === "invalid"}
            disabled={busy}
          />
          <datalist id="known-devices">
            {known.map((k) => (
              <option key={k.deviceId} value={formatDeviceId(k.deviceId)} />
            ))}
          </datalist>
          {idCheck === "invalid" && (
            <Localized id="device-id-invalid">
              <span className="field-error" />
            </Localized>
          )}
        </label>
        <label className="field">
          <Localized id="connect-password-label">
            <span />
          </Localized>
          <input
            ref={passwordField}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="off"
            required
            disabled={busy}
          />
        </label>
        {codeOpen ? (
          <label className="field">
            <Localized id="connect-second-factor-label">
              <span />
            </Localized>
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder={l10n.getString("connect-second-factor-placeholder")}
              autoComplete="one-time-code"
              spellCheck={false}
              className="mono"
              disabled={busy}
            />
          </label>
        ) : (
          <button type="button" className="link" onClick={() => setShowCode(true)}>
            <Localized id="connect-second-factor-toggle">
              <span />
            </Localized>
          </button>
        )}
        <label className="check">
          <input
            type="checkbox"
            checked={viewOnly}
            onChange={(e) => setViewOnly(e.target.checked)}
            disabled={busy}
          />
          <Localized id="connect-view-only">
            <span />
          </Localized>
        </label>
        {failure && !identity && (
          <div className="error-box" role="alert">
            <FailureText failure={failure} />
            {failure.reason === "key-corrupt" && (
              <button
                type="button"
                className="secondary"
                onClick={() => void regenerateKey().then(() => setFailure(null))}
              >
                <Localized id="key-regenerate">
                  <span />
                </Localized>
              </button>
            )}
          </div>
        )}
        {busy ? (
          <div className="progress">
            <Localized id={`connect-stage-${stage ?? "contacting"}`}>
              <span />
            </Localized>
            <button type="button" className="secondary" onClick={() => void cancelConnect()}>
              <Localized id="connect-cancel">
                <span />
              </Localized>
            </button>
          </div>
        ) : (
          <button type="submit" disabled={idCheck !== "ok" || password === ""}>
            <Localized id="connect-button">
              <span />
            </Localized>
          </button>
        )}
        <Localized id="connect-lockout-hint">
          <p className="muted small" />
        </Localized>
      </form>
      {identity && (
        <IdentityDialog
          prompt={identity}
          onCancel={() => {
            void cancelIdentity(identity.attempt);
            setFailure(null);
          }}
          onContinue={() => finish(confirmIdentity(identity.attempt))}
        />
      )}
    </Page>
  );
}

function Page({
  devLan,
  lanMode,
  setLanMode,
  children,
}: {
  devLan: boolean;
  lanMode: boolean;
  setLanMode: (on: boolean) => void;
  children: ReactNode;
}) {
  return (
    <main className="page">
      <header className="page-header">
        <Localized id="app-name">
          <h1 />
        </Localized>
        {devLan && (
          <label className="check">
            <input
              type="checkbox"
              checked={lanMode}
              onChange={(e) => setLanMode(e.target.checked)}
            />
            <Localized id="connect-dev-lan-toggle">
              <span />
            </Localized>
          </label>
        )}
        <LanguagePicker />
      </header>
      {children}
    </main>
  );
}
