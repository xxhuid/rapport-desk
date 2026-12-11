import { Localized } from "@fluent/react";
import { useState, type FormEvent } from "react";
import { asSettingsFailure, setPassword, type SettingsFailure } from "./api";
import { SettingsErrorText } from "./SettingsErrorText";

/** set: no password yet; change: the current one is needed; reset: the
 * client runs elevated and a forgotten password is replaced. */
export type PasswordMode = "set" | "change" | "reset";

interface Props {
  mode: PasswordMode;
  onClose: () => void;
}

/** Sets or changes the connection password (design 2.3). Rules are
 * checked by the agent when saving, not on each key press. */
export function PasswordDialog({ mode, onClose }: Props) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [failure, setFailure] = useState<SettingsFailure | null>(null);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const call = setPassword(mode === "change" ? current : null, next, repeat);
    // Rust has them now; nothing is kept here.
    setCurrent("");
    setNext("");
    setRepeat("");
    setBusy(true);
    setFailure(null);
    call
      .then(() => setDone(true))
      .catch((err: unknown) => setFailure(asSettingsFailure(err)))
      .finally(() => setBusy(false));
  };

  return (
    <div className="dialog-backdrop" role="presentation">
      <form
        className="card dialog"
        role="dialog"
        aria-labelledby="password-dialog-title"
        onSubmit={submit}
      >
        <Localized id={`password-dialog-title-${mode}`}>
          <h2 id="password-dialog-title" />
        </Localized>
        {done ? (
          <>
            <Localized id="password-saved">
              <p />
            </Localized>
            <div className="actions">
              <button type="button" onClick={onClose} autoFocus>
                <Localized id="dialog-close">
                  <span />
                </Localized>
              </button>
            </div>
          </>
        ) : (
          <>
            {mode === "change" && (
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
            )}
            <label className="field">
              <Localized id="password-new">
                <span />
              </Localized>
              <input
                type="password"
                value={next}
                onChange={(e) => setNext(e.target.value)}
                autoComplete="off"
                autoFocus={mode !== "change"}
                required
                disabled={busy}
              />
            </label>
            <label className="field">
              <Localized id="password-repeat">
                <span />
              </Localized>
              <input
                type="password"
                value={repeat}
                onChange={(e) => setRepeat(e.target.value)}
                autoComplete="off"
                required
                disabled={busy}
              />
            </label>
            <Localized id="password-rules-hint">
              <p className="muted small" />
            </Localized>
            {failure && <SettingsErrorText failure={failure} />}
            {busy ? (
              <Localized id="password-saving">
                <p className="progress" />
              </Localized>
            ) : (
              <div className="actions">
                <button type="submit" disabled={next === "" || repeat === ""}>
                  <Localized id="password-save">
                    <span />
                  </Localized>
                </button>
                <button type="button" className="secondary" onClick={onClose}>
                  <Localized id="dialog-cancel">
                    <span />
                  </Localized>
                </button>
              </div>
            )}
          </>
        )}
      </form>
    </div>
  );
}
