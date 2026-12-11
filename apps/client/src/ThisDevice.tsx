import { Localized } from "@fluent/react";
import { useEffect, useState } from "react";
import {
  agentStatus,
  authSettings,
  onAgentStatus,
  onAuthSettings,
  type AgentStatus,
  type AuthSettings,
} from "./api";
import { formatDeviceId } from "./deviceId";

/** This computer's ID and its agent's state (docs/stage2-client-design.md
 * 7.1), and whether others can control it (stage2-unattended-design 2.2). */
export function ThisDevice({ onOpenSettings }: { onOpenSettings: () => void }) {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [auth, setAuth] = useState<AuthSettings | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const subs = [onAgentStatus(setStatus), onAuthSettings(setAuth)];
    void agentStatus().then(setStatus);
    void authSettings().then(setAuth);
    return () => {
      for (const s of subs) void s.then((unlisten) => unlisten());
    };
  }, []);

  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(t);
  }, [copied]);

  if (!status) return null;
  const id = status.deviceId;
  return (
    <section className="card this-device">
      <div className="this-device-row">
        <span className={`status-dot status-${status.state}`} aria-hidden="true" />
        <Localized id="this-device-label">
          <span className="muted" />
        </Localized>
        {id && <span className="mono device-id">{formatDeviceId(id)}</span>}
        {id && (
          <button
            type="button"
            className="link"
            onClick={() => void navigator.clipboard.writeText(id).then(() => setCopied(true))}
          >
            <Localized id={copied ? "this-device-copied" : "this-device-copy"}>
              <span />
            </Localized>
          </button>
        )}
      </div>
      <Localized id={`agent-state-${status.state}`}>
        <p className="muted" />
      </Localized>
      {status.offlineReason && (
        <Localized id={`agent-offline-${status.offlineReason}`}>
          <p className="notice" />
        </Localized>
      )}
      {auth && (
        <div className="this-device-row">
          <Localized id={`this-device-auth-${authState(auth)}`}>
            <span className={auth.passwordSet ? "muted" : "warning-text"} />
          </Localized>
          {auth.totpEnabled && auth.recoveryCodesLeft < 3 && (
            <Localized id="this-device-recovery-low" vars={{ count: auth.recoveryCodesLeft }}>
              <span className="warning-text" />
            </Localized>
          )}
          <button type="button" className="link" onClick={onOpenSettings}>
            <Localized id="this-device-settings">
              <span />
            </Localized>
          </button>
        </div>
      )}
    </section>
  );
}

function authState(a: AuthSettings): "none" | "password" | "totp" {
  if (!a.passwordSet) return "none";
  return a.totpEnabled ? "totp" : "password";
}
