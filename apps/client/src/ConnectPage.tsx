import { Localized, useLocalization } from "@fluent/react";
import { useState, type FormEvent } from "react";
import { asFailure, connect, type Failure, type SessionId } from "./api";
import { LanguagePicker } from "./LanguagePicker";

interface Props {
  onConnected: (session: SessionId, host: string, viewOnly: boolean) => void;
  onFailed: (failure: Failure) => void;
}

// The pairing code is single-use and never stored; it is handed to Rust and
// dropped from component state when the form unmounts.
export function ConnectPage({ onConnected, onFailed }: Props) {
  const { l10n } = useLocalization();
  const [host, setHost] = useState("");
  const [code, setCode] = useState("");
  const [viewOnly, setViewOnly] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const session = await connect(host.trim(), code.trim(), viewOnly);
      onConnected(session, host.trim(), viewOnly);
    } catch (err) {
      onFailed(asFailure(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="page">
      <header className="page-header">
        <Localized id="app-name">
          <h1 />
        </Localized>
        <LanguagePicker />
      </header>
      <form className="card" onSubmit={(e) => void submit(e)}>
        <Localized id="connect-title">
          <h2 />
        </Localized>
        <Localized id="connect-dev-notice">
          <p className="notice" />
        </Localized>
        <label className="field">
          <Localized id="connect-host-label">
            <span />
          </Localized>
          <input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder={l10n.getString("connect-host-placeholder")}
            autoFocus
            required
            spellCheck={false}
          />
        </label>
        <label className="field">
          <Localized id="connect-code-label">
            <span />
          </Localized>
          <input
            value={code}
            onChange={(e) => setCode(e.target.value)}
            required
            autoComplete="off"
            spellCheck={false}
            className="mono"
          />
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={viewOnly}
            onChange={(e) => setViewOnly(e.target.checked)}
          />
          <Localized id="connect-view-only">
            <span />
          </Localized>
        </label>
        <button type="submit" disabled={busy || host.trim() === "" || code.trim() === ""}>
          <Localized id={busy ? "connect-connecting" : "connect-button"}>
            <span />
          </Localized>
        </button>
      </form>
    </main>
  );
}
