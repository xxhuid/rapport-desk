import { Localized } from "@fluent/react";
import { useEffect, useState } from "react";
import { agentStatus, onAgentStatus, type AgentStatus } from "./api";
import { formatDeviceId } from "./deviceId";

/** This computer's ID and its agent's state (docs/stage2-client-design.md
 * 7.1). */
export function ThisDevice() {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const sub = onAgentStatus(setStatus);
    void agentStatus().then(setStatus);
    return () => void sub.then((unlisten) => unlisten());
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
    </section>
  );
}
