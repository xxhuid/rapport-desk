import { Localized } from "@fluent/react";
import type { Failure } from "./api";
import { FailureText } from "./FailureText";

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
        <FailureText failure={failure} />
        <button onClick={onBack} autoFocus>
          <Localized id="session-ended-back">
            <span />
          </Localized>
        </button>
      </div>
    </main>
  );
}
