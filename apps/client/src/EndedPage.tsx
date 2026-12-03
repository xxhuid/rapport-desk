import { Localized } from "@fluent/react";
import type { Failure } from "./api";

interface Props {
  failure: Failure;
  /** False when the connection attempt itself failed. */
  duringSession: boolean;
  onBack: () => void;
}

export function EndedPage({ failure, duringSession, onBack }: Props) {
  return (
    <main className="page">
      <div className="card">
        <Localized id={duringSession ? "session-ended-title" : "connect-failed-title"}>
          <h2 />
        </Localized>
        <Localized id={`end-reason-${failure.reason}`}>
          <p />
        </Localized>
        {failure.detail && (
          <Localized id="session-ended-details" vars={{ detail: failure.detail }}>
            <p className="detail mono" />
          </Localized>
        )}
        <button onClick={onBack} autoFocus>
          <Localized id="session-ended-back">
            <span />
          </Localized>
        </button>
      </div>
    </main>
  );
}
