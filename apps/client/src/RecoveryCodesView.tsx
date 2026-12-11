import { Localized, useLocalization } from "@fluent/react";
import { useState } from "react";
import { asSettingsFailure, saveRecoveryCodes, type SettingsFailure } from "./api";
import { SettingsErrorText } from "./SettingsErrorText";

interface Props {
  codes: string[];
  /** Called once the user confirms the codes are kept elsewhere; the codes
   * are then gone from the UI for good. */
  onDone: () => void;
}

/** New recovery codes, shown once (design 2.3 step 3). */
export function RecoveryCodesView({ codes, onDone }: Props) {
  const { l10n } = useLocalization();
  const [kept, setKept] = useState(false);
  const [copied, setCopied] = useState(false);
  const [saved, setSaved] = useState(false);
  const [failure, setFailure] = useState<SettingsFailure | null>(null);

  const copy = () => {
    void navigator.clipboard.writeText(codes.join("\n")).then(() => setCopied(true));
  };
  const save = () => {
    setFailure(null);
    saveRecoveryCodes(
      l10n.getString("recovery-file-heading"),
      codes,
      l10n.getString("recovery-file-name"),
    )
      .then(setSaved)
      .catch((e: unknown) => setFailure(asSettingsFailure(e)));
  };

  return (
    <>
      <Localized id="recovery-intro" vars={{ count: codes.length }}>
        <p />
      </Localized>
      <ol className="recovery-codes mono">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ol>
      <div className="actions">
        <button type="button" className="secondary" onClick={copy}>
          <Localized id={copied ? "recovery-copied" : "recovery-copy"}>
            <span />
          </Localized>
        </button>
        <button type="button" className="secondary" onClick={save}>
          <Localized id={saved ? "recovery-saved" : "recovery-save"}>
            <span />
          </Localized>
        </button>
      </div>
      {failure && <SettingsErrorText failure={failure} />}
      <label className="check">
        <input type="checkbox" checked={kept} onChange={(e) => setKept(e.target.checked)} />
        <Localized id="recovery-ack">
          <span />
        </Localized>
      </label>
      <div className="actions">
        <button type="button" disabled={!kept} onClick={onDone}>
          <Localized id="recovery-done">
            <span />
          </Localized>
        </button>
      </div>
    </>
  );
}
