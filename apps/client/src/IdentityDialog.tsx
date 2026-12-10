import { Localized } from "@fluent/react";
import type { IdentityPrompt } from "./api";
import { formatDeviceId } from "./deviceId";

interface Props {
  prompt: IdentityPrompt;
  onCancel: () => void;
  onContinue: () => void;
}

/** The other device's key changed (docs/stage2-client-design.md 6.3).
 * Cancel is the default: continuing trusts the new key. */
export function IdentityDialog({ prompt, onCancel, onContinue }: Props) {
  return (
    <div className="dialog-backdrop" role="presentation">
      <div className="card dialog" role="alertdialog" aria-labelledby="identity-title">
        <Localized id="identity-title">
          <h2 id="identity-title" />
        </Localized>
        <Localized id="identity-body" vars={{ device: formatDeviceId(prompt.deviceId) }}>
          <p />
        </Localized>
        <dl className="fingerprints">
          <Localized id="identity-old">
            <dt />
          </Localized>
          <dd className="mono">{prompt.oldFingerprint}</dd>
          <Localized id="identity-new">
            <dt />
          </Localized>
          <dd className="mono">{prompt.newFingerprint}</dd>
        </dl>
        <Localized id="identity-hint">
          <p className="muted" />
        </Localized>
        <div className="actions">
          <button type="button" onClick={onCancel} autoFocus>
            <Localized id="identity-cancel">
              <span />
            </Localized>
          </button>
          <button type="button" className="secondary" onClick={onContinue}>
            <Localized id="identity-continue">
              <span />
            </Localized>
          </button>
        </div>
      </div>
    </div>
  );
}
