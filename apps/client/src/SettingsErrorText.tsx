import { Localized, useLocalization } from "@fluent/react";
import type { SettingsFailure } from "./api";

/** A refused settings change: the reason, then what to do about it. */
export function SettingsErrorText({ failure }: { failure: SettingsFailure }) {
  const { l10n } = useLocalization();
  const s = failure.retryAfterS ?? 0;
  const vars = {
    minutes: Math.max(1, Math.ceil(s / 60)),
    attempts: failure.attemptsLeft ?? 0,
  };
  // zxcvbn feedback without a translation is left out rather than shown
  // as a message ID.
  const known = (id: string) => (l10n.getBundle(id) ? id : null);
  const warning = failure.warning ? known(`password-warning-${failure.warning}`) : null;
  const suggestions = failure.suggestions
    .map((c) => known(`password-suggestion-${c}`))
    .filter((id): id is string => id !== null);
  return (
    <div className="error-box" role="alert">
      <Localized id={`settings-error-${failure.reason}`} vars={vars}>
        <p />
      </Localized>
      {failure.rule && (
        <Localized id={`password-rule-${failure.rule}`}>
          <p />
        </Localized>
      )}
      {warning && (
        <Localized id={warning}>
          <p />
        </Localized>
      )}
      {suggestions.length > 0 && (
        <ul className="suggestions">
          {suggestions.map((id) => (
            <Localized key={id} id={id}>
              <li />
            </Localized>
          ))}
        </ul>
      )}
      {failure.detail && (
        <Localized id="session-ended-details" vars={{ detail: failure.detail }}>
          <p className="detail mono" />
        </Localized>
      )}
    </div>
  );
}
