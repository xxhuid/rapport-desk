import { Localized } from "@fluent/react";
import { languageName, SUPPORTED_LOCALES, useLocaleChoice } from "./i18n";

export function LanguagePicker() {
  const { preference, setPreference } = useLocaleChoice();
  return (
    <label className="language">
      <Localized id="language-label">
        <span />
      </Localized>
      <select
        value={preference ?? ""}
        onChange={(e) => setPreference(e.target.value === "" ? null : e.target.value)}
      >
        <Localized id="language-system">
          <option value="" />
        </Localized>
        {SUPPORTED_LOCALES.map((l) => (
          <option key={l} value={l}>
            {languageName(l)}
          </option>
        ))}
      </select>
    </label>
  );
}
