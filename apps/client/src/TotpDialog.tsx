import { Localized, useLocalization } from "@fluent/react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  asSettingsFailure,
  regenerateRecoveryCodes,
  totpBegin,
  totpCancel,
  totpConfirm,
  totpDisable,
  type SettingsFailure,
  type TotpSetup,
} from "./api";
import { useLocaleChoice } from "./i18n";
import { RecoveryCodesView } from "./RecoveryCodesView";
import { SettingsErrorText } from "./SettingsErrorText";

/** enable: password, QR code, recovery codes; disable: password;
 * regenerate: password, recovery codes (design 2.3). */
export type TotpAction = "enable" | "disable" | "regenerate";

type Step =
  | { kind: "password" }
  | { kind: "scan"; setup: TotpSetup }
  | { kind: "codes"; codes: string[] }
  | { kind: "done" };

interface Props {
  action: TotpAction;
  onClose: () => void;
}

export function TotpDialog({ action, onClose }: Props) {
  const { l10n } = useLocalization();
  const { current: locale } = useLocaleChoice();
  const [step, setStep] = useState<Step>({ kind: "password" });
  const [current, setCurrent] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<SettingsFailure | null>(null);
  // A setup left open is cancelled so its secret is wiped at once.
  const pending = useRef<string | null>(null);
  useEffect(() => {
    pending.current = step.kind === "scan" ? step.setup.setup : null;
  }, [step]);
  useEffect(
    () => () => {
      if (pending.current) void totpCancel(pending.current);
    },
    [],
  );

  const run = <T,>(call: Promise<T>, then: (v: T) => void) => {
    setBusy(true);
    setFailure(null);
    call
      .then(then)
      .catch((err: unknown) => {
        const f = asSettingsFailure(err);
        setFailure(f);
        // The setup is gone at the agent: start again from the password.
        if (f.reason === "totp-setup-expired") setStep({ kind: "password" });
      })
      .finally(() => setBusy(false));
  };

  const submitPassword = (e: FormEvent) => {
    e.preventDefault();
    const pw = current;
    setCurrent("");
    switch (action) {
      case "enable":
        run(totpBegin(pw), (setup) => setStep({ kind: "scan", setup }));
        break;
      case "disable":
        run(totpDisable(pw), () => setStep({ kind: "done" }));
        break;
      case "regenerate":
        run(regenerateRecoveryCodes(pw), (codes) => setStep({ kind: "codes", codes }));
        break;
    }
  };

  const submitCode = (e: FormEvent) => {
    e.preventDefault();
    if (step.kind !== "scan") return;
    const c = code;
    setCode("");
    run(totpConfirm(step.setup.setup, c), (codes) => setStep({ kind: "codes", codes }));
  };

  const cancel = () => {
    if (step.kind === "scan") void totpCancel(step.setup.setup);
    pending.current = null;
    onClose();
  };

  let body;
  switch (step.kind) {
    case "password":
      body = (
        <form className="dialog-body" onSubmit={submitPassword}>
          <Localized id={`totp-${action}-intro`}>
            <p />
          </Localized>
          <label className="field">
            <Localized id="password-current">
              <span />
            </Localized>
            <input
              type="password"
              value={current}
              onChange={(e) => setCurrent(e.target.value)}
              autoComplete="off"
              autoFocus
              required
              disabled={busy}
            />
          </label>
          {failure && <SettingsErrorText failure={failure} />}
          {busy ? (
            <Localized id="settings-checking">
              <p className="progress" />
            </Localized>
          ) : (
            <div className="actions">
              <button type="submit" disabled={current === ""}>
                <Localized id={action === "disable" ? "totp-disable" : "settings-continue"}>
                  <span />
                </Localized>
              </button>
              <button type="button" className="secondary" onClick={cancel}>
                <Localized id="dialog-cancel">
                  <span />
                </Localized>
              </button>
            </div>
          )}
        </form>
      );
      break;
    case "scan":
      body = (
        <form className="dialog-body" onSubmit={submitCode}>
          <Localized id="totp-scan">
            <p />
          </Localized>
          {/* Drawn in Rust (qrcode crate); as an image, never as markup. */}
          <img
            className="qr"
            alt={l10n.getString("totp-qr-label")}
            src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(step.setup.qrSvg)}`}
          />
          <Localized id="totp-manual">
            <p className="muted small" />
          </Localized>
          <p className="mono secret">{step.setup.secret}</p>
          <label className="field">
            <Localized id="totp-code-label">
              <span />
            </Localized>
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={7}
              autoFocus
              required
              spellCheck={false}
              className="mono"
              disabled={busy}
            />
          </label>
          <Localized id="totp-expires" vars={{ time: timeOfDay(step.setup.expiresAtS, locale) }}>
            <p className="muted small" />
          </Localized>
          {failure && <SettingsErrorText failure={failure} />}
          <div className="actions">
            <button type="submit" disabled={busy || code.trim() === ""}>
              <Localized id="totp-confirm">
                <span />
              </Localized>
            </button>
            <button type="button" className="secondary" onClick={cancel}>
              <Localized id="dialog-cancel">
                <span />
              </Localized>
            </button>
          </div>
        </form>
      );
      break;
    case "codes":
      body = (
        <div className="dialog-body">
          {action === "enable" && (
            <Localized id="totp-enabled">
              <p />
            </Localized>
          )}
          <RecoveryCodesView codes={step.codes} onDone={onClose} />
        </div>
      );
      break;
    case "done":
      body = (
        <div className="dialog-body">
          <Localized id="totp-disabled">
            <p />
          </Localized>
          <div className="actions">
            <button type="button" onClick={onClose} autoFocus>
              <Localized id="dialog-close">
                <span />
              </Localized>
            </button>
          </div>
        </div>
      );
      break;
  }

  return (
    <div className="dialog-backdrop" role="presentation">
      <div className="card dialog" role="dialog" aria-labelledby="totp-dialog-title">
        <Localized id={`totp-${action}-title`}>
          <h2 id="totp-dialog-title" />
        </Localized>
        {body}
      </div>
    </div>
  );
}

/** "14:05" in the UI's language, local time zone. */
export function timeOfDay(unixS: number, locale: string): string {
  return new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit" }).format(
    new Date(unixS * 1000),
  );
}
