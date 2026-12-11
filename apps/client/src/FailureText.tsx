import { Localized } from "@fluent/react";
import type { Failure } from "./api";

/** Variables every end-reason message may use. */
export function failureVars(f: Failure): Record<string, number> {
  const s = f.retryAfterS ?? 0;
  return { minutes: Math.ceil(s / 60), seconds: s };
}

/** The localized reason, then the technical detail if there is one. */
export function FailureText({ failure }: { failure: Failure }) {
  return (
    <>
      <Localized id={`end-reason-${failure.reason}`} vars={failureVars(failure)}>
        <p />
      </Localized>
      {failure.detail && (
        <Localized id="session-ended-details" vars={{ detail: failure.detail }}>
          <p className="detail mono" />
        </Localized>
      )}
    </>
  );
}
