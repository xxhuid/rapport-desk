import { Localized } from "@fluent/react";
import { useEffect, useState, type FormEvent } from "react";
import {
  agentStatus,
  asSettingsFailure,
  authSettings,
  onAgentStatus,
  onAuthSettings,
  restartElevated,
  setInviteCode,
  type AgentStatus,
  type AuthSettings,
  type SettingsFailure,
} from "./api";
import { useLocaleChoice } from "./i18n";
import { PasswordDialog, type PasswordMode } from "./PasswordDialog";
import { SettingsErrorText } from "./SettingsErrorText";
import { TotpDialog, type TotpAction } from "./TotpDialog";

type Dialog = { kind: "password"; mode: PasswordMode } | { kind: "totp"; action: TotpAction };

/** This computer's remote access: the password others use to control it,
 * the verification code and the invite code (design 2.3). Everything is
 * decided by the local agent; this page only asks. */
export function UnattendedPage({ onBack }: { onBack: () => void }) {
  const { current: locale } = useLocaleChoice();
  const [settings, setSettings] = useState<AuthSettings | null | undefined>(undefined);
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [forgot, setForgot] = useState(false);
  const [failure, setFailure] = useState<SettingsFailure | null>(null);
  const [now, setNow] = useState(() => Date.now() / 1000);

  useEffect(() => {
    const subs = [onAuthSettings(setSettings), onAgentStatus(setStatus)];
    void authSettings().then(setSettings);
    void agentStatus().then(setStatus);
    const t = window.setInterval(() => setNow(Date.now() / 1000), 15_000);
    return () => {
      window.clearInterval(t);
      for (const s of subs) void s.then((unlisten) => unlisten());
    };
  }, []);

  const elevate = () => {
    setFailure(null);
    restartElevated().catch((e: unknown) => setFailure(asSettingsFailure(e)));
  };

  const s = settings;
  const lockedFor = s?.lockedUntilS ? Math.max(0, s.lockedUntilS - now) : 0;
  const locked = lockedFor > 0;
  const needsInvite =
    status?.offlineReason === "invite-required" || status?.offlineReason === "invite-invalid";

  return (
    <main className="page">
      <header className="page-header">
        <button type="button" className="link" onClick={onBack}>
          <Localized id="unattended-back">
            <span />
          </Localized>
        </button>
      </header>
      <section className="card">
        <Localized id="unattended-title">
          <h2 />
        </Localized>
        <Localized id="unattended-intro">
          <p className="muted" />
        </Localized>
        {s === undefined ? null : s === null ? (
          <Localized id="unattended-no-agent">
            <p className="notice" />
          </Localized>
        ) : (
          <>
            {s.elevated && (
              <Localized id="unattended-elevated">
                <p className="notice" />
              </Localized>
            )}
            {locked && (
              <Localized
                id="settings-error-settings-locked"
                vars={{ minutes: Math.max(1, Math.ceil(lockedFor / 60)) }}
              >
                <p className="error-box" role="alert" />
              </Localized>
            )}
            {needsInvite && <InviteForm />}
            <div className="setting-row">
              <div className="setting-text">
                <Localized id="unattended-password-label">
                  <strong />
                </Localized>
                {s.passwordSet ? (
                  s.passwordSetAtS ? (
                    <Localized
                      id="unattended-password-set-at"
                      vars={{ date: formatDate(s.passwordSetAtS, locale) }}
                    >
                      <span className="muted" />
                    </Localized>
                  ) : (
                    <Localized id="unattended-password-set">
                      <span className="muted" />
                    </Localized>
                  )
                ) : (
                  <Localized id="unattended-password-not-set">
                    <span className="warning-text" />
                  </Localized>
                )}
              </div>
              <div className="actions">
                {!s.passwordSet ? (
                  <button
                    type="button"
                    onClick={() => setDialog({ kind: "password", mode: "set" })}
                  >
                    <Localized id="unattended-password-set-button">
                      <span />
                    </Localized>
                  </button>
                ) : s.elevated ? (
                  <button
                    type="button"
                    disabled={locked}
                    onClick={() => setDialog({ kind: "password", mode: "reset" })}
                  >
                    <Localized id="unattended-password-reset-button">
                      <span />
                    </Localized>
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={locked}
                    onClick={() => setDialog({ kind: "password", mode: "change" })}
                  >
                    <Localized id="unattended-password-change-button">
                      <span />
                    </Localized>
                  </button>
                )}
              </div>
            </div>
            {s.passwordSet && !s.elevated && (
              <button type="button" className="link" onClick={() => setForgot(!forgot)}>
                <Localized id="unattended-forgot">
                  <span />
                </Localized>
              </button>
            )}
            {forgot && !s.elevated && (
              <div className="hint-box">
                <Localized id="unattended-forgot-hint">
                  <p />
                </Localized>
                <button type="button" className="secondary" onClick={elevate}>
                  <Localized id="unattended-restart-elevated">
                    <span />
                  </Localized>
                </button>
              </div>
            )}
            <div className="setting-row">
              <div className="setting-text">
                <Localized id="unattended-totp-label">
                  <strong />
                </Localized>
                {s.totpEnabled ? (
                  <Localized id="unattended-totp-on" vars={{ count: s.recoveryCodesLeft }}>
                    <span className={s.recoveryCodesLeft < 3 ? "warning-text" : "muted"} />
                  </Localized>
                ) : (
                  <Localized id="unattended-totp-off">
                    <span className="muted" />
                  </Localized>
                )}
              </div>
              <div className="actions">
                {s.totpEnabled ? (
                  <>
                    <button
                      type="button"
                      className="secondary"
                      disabled={locked}
                      onClick={() => setDialog({ kind: "totp", action: "regenerate" })}
                    >
                      <Localized id="unattended-recovery-regenerate">
                        <span />
                      </Localized>
                    </button>
                    <button
                      type="button"
                      className="secondary"
                      disabled={locked}
                      onClick={() => setDialog({ kind: "totp", action: "disable" })}
                    >
                      <Localized id="totp-disable">
                        <span />
                      </Localized>
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    disabled={locked || !s.passwordSet}
                    onClick={() => setDialog({ kind: "totp", action: "enable" })}
                  >
                    <Localized id="unattended-totp-enable">
                      <span />
                    </Localized>
                  </button>
                )}
              </div>
            </div>
            {!s.passwordSet && (
              <Localized id="unattended-totp-needs-password">
                <p className="muted small" />
              </Localized>
            )}
            {failure && <SettingsErrorText failure={failure} />}
          </>
        )}
      </section>
      {dialog?.kind === "password" && (
        <PasswordDialog mode={dialog.mode} onClose={() => setDialog(null)} />
      )}
      {dialog?.kind === "totp" && (
        <TotpDialog action={dialog.action} onClose={() => setDialog(null)} />
      )}
    </main>
  );
}

/** The invite code for the first registration (design 2.3, decision 5). */
function InviteForm() {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [failure, setFailure] = useState<SettingsFailure | null>(null);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const c = code;
    setBusy(true);
    setFailure(null);
    setInviteCode(c)
      .then(() => {
        setCode("");
        setSent(true);
      })
      .catch((err: unknown) => setFailure(asSettingsFailure(err)))
      .finally(() => setBusy(false));
  };

  return (
    <form className="hint-box" onSubmit={submit}>
      <Localized id="unattended-invite-hint">
        <p />
      </Localized>
      <label className="field">
        <Localized id="unattended-invite-label">
          <span />
        </Localized>
        <input
          value={code}
          onChange={(e) => {
            setCode(e.target.value.toUpperCase());
            setSent(false);
          }}
          placeholder="XXXX-XXXX-XXXX-XXXX"
          spellCheck={false}
          className="mono"
          required
          disabled={busy}
        />
      </label>
      {failure && <SettingsErrorText failure={failure} />}
      {sent && (
        <Localized id="unattended-invite-sent">
          <p className="muted" />
        </Localized>
      )}
      <button type="submit" disabled={busy || code.trim() === ""}>
        <Localized id="unattended-invite-save">
          <span />
        </Localized>
      </button>
    </form>
  );
}

/** A date in the UI's language, local time zone. */
function formatDate(unixS: number, locale: string): string {
  return new Intl.DateTimeFormat(locale, { dateStyle: "medium" }).format(new Date(unixS * 1000));
}
