import { FluentBundle, FluentResource } from "@fluent/bundle";
import { negotiateLanguages } from "@fluent/langneg";
import { LocalizationProvider, ReactLocalization } from "@fluent/react";
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

// Every .ftl file under the repository-wide locales/ directory, shared with
// the Rust side (crates/i18n). Adding a language needs no code change.
const files = import.meta.glob<string>("../../../locales/*/*.ftl", {
  query: "?raw",
  import: "default",
  eager: true,
});

const FALLBACK = "en";
const resources = new Map<string, FluentResource[]>();
for (const [path, source] of Object.entries(files)) {
  const locale = path.split("/").at(-2);
  if (!locale) continue;
  const list = resources.get(locale) ?? [];
  list.push(new FluentResource(source));
  resources.set(locale, list);
}

export const SUPPORTED_LOCALES = [...resources.keys()].sort();

// The language preference is not a secret, so localStorage is fine here.
const STORAGE_KEY = "rapport.locale";

function bundle(locale: string): FluentBundle {
  // No Unicode isolation marks around arguments: they show up as stray
  // characters, and no right-to-left language is supported yet.
  const b = new FluentBundle(locale, { useIsolating: false });
  for (const r of resources.get(locale) ?? []) b.addResource(r);
  return b;
}

function resolve(preference: string | null): string[] {
  const requested = preference ? [preference] : [...navigator.languages];
  // Any Chinese variant maps to zh-CN until other Chinese locales ship.
  const mapped = requested.map((l) => (l.toLowerCase().startsWith("zh") ? "zh-CN" : l));
  return negotiateLanguages(mapped, SUPPORTED_LOCALES, { defaultLocale: FALLBACK });
}

interface LocaleChoice {
  /** null = follow the operating system. */
  preference: string | null;
  current: string;
  setPreference: (locale: string | null) => void;
}

const LocaleContext = createContext<LocaleChoice | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [preference, setPref] = useState<string | null>(() => localStorage.getItem(STORAGE_KEY));
  const locales = useMemo(() => resolve(preference), [preference]);
  const l10n = useMemo(() => {
    // Fallback per message: the chosen language first, then English.
    const chain = [...new Set([...locales, FALLBACK])];
    return new ReactLocalization(chain.map(bundle));
  }, [locales]);
  const choice = useMemo<LocaleChoice>(
    () => ({
      preference,
      current: locales[0] ?? FALLBACK,
      setPreference: (locale) => {
        if (locale) localStorage.setItem(STORAGE_KEY, locale);
        else localStorage.removeItem(STORAGE_KEY);
        setPref(locale);
      },
    }),
    [preference, locales],
  );
  useEffect(() => {
    document.documentElement.lang = choice.current;
  }, [choice]);
  return (
    <LocaleContext.Provider value={choice}>
      <LocalizationProvider l10n={l10n}>{children}</LocalizationProvider>
    </LocaleContext.Provider>
  );
}

export function useLocaleChoice(): LocaleChoice {
  const c = useContext(LocaleContext);
  if (!c) throw new Error("useLocaleChoice outside I18nProvider");
  return c;
}

/** Native name of a language, in that language (e.g. "中文（中国）"). */
export function languageName(locale: string): string {
  try {
    return new Intl.DisplayNames([locale], { type: "language" }).of(locale) ?? locale;
  } catch {
    return locale;
  }
}
