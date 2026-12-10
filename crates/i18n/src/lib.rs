//! Localization for every Rust component (AGENTS.md "多语言").
//!
//! Resources live in `locales/<BCP 47>/*.ftl` at the repository root and are
//! embedded at compile time, so binaries are self-contained. The React UI
//! reads the same files with `@fluent/react`.
#![forbid(unsafe_code)]

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource};
use unic_langid::LanguageIdentifier;

pub use fluent_bundle::FluentArgs as Args;
pub use fluent_bundle::FluentValue;

/// Fallback language when a message or a whole locale is missing.
pub const FALLBACK: &str = "en";

/// Embedded resources: (locale, file name, contents).
/// Adding a file under `locales/` without listing it here fails the tests.
pub const RESOURCES: &[(&str, &str, &str)] = &[
    (
        "en",
        "common.ftl",
        include_str!("../../../locales/en/common.ftl"),
    ),
    (
        "en",
        "client.ftl",
        include_str!("../../../locales/en/client.ftl"),
    ),
    (
        "en",
        "agent.ftl",
        include_str!("../../../locales/en/agent.ftl"),
    ),
    (
        "zh-CN",
        "common.ftl",
        include_str!("../../../locales/zh-CN/common.ftl"),
    ),
    (
        "zh-CN",
        "client.ftl",
        include_str!("../../../locales/zh-CN/client.ftl"),
    ),
    (
        "zh-CN",
        "agent.ftl",
        include_str!("../../../locales/zh-CN/agent.ftl"),
    ),
];

/// Locales that ship with the application.
pub fn supported_locales() -> Vec<&'static str> {
    let mut v: Vec<&str> = RESOURCES.iter().map(|(l, _, _)| *l).collect();
    v.dedup();
    v
}

/// Picks the best supported locale for a requested BCP 47 tag.
///
/// Any Chinese variant except Traditional maps to `zh-CN` until `zh-TW`
/// ships; unknown languages fall back to English.
pub fn negotiate(requested: &str) -> &'static str {
    let Ok(id) = requested.replace('_', "-").parse::<LanguageIdentifier>() else {
        return FALLBACK;
    };
    let lang = id.language.as_str();
    let supported = supported_locales();
    // Exact match first (e.g. "zh-CN", "en").
    if let Some(l) = supported
        .iter()
        .find(|l| l.eq_ignore_ascii_case(&id.to_string()))
    {
        return l;
    }
    if lang == "zh" {
        let traditional = id.script.is_some_and(|s| s.as_str() == "Hant")
            || id
                .region
                .is_some_and(|r| matches!(r.as_str(), "TW" | "HK" | "MO"));
        if !traditional || !supported.contains(&"zh-TW") {
            return "zh-CN";
        }
        return "zh-TW";
    }
    supported
        .iter()
        .find(|l| l.split('-').next() == Some(lang))
        .copied()
        .unwrap_or(FALLBACK)
}

/// The operating system's UI language, negotiated to a supported locale.
pub fn system_locale() -> &'static str {
    sys_locale::get_locale().map_or(FALLBACK, |l| negotiate(&l))
}

/// Formats messages for one locale, falling back to English per message.
pub struct Localizer {
    locale: &'static str,
    primary: FluentBundle<FluentResource>,
    fallback: FluentBundle<FluentResource>,
}

impl std::fmt::Debug for Localizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Localizer")
            .field("locale", &self.locale)
            .finish()
    }
}

impl Localizer {
    /// Creates a localizer for `requested` (any BCP 47 tag).
    pub fn new(requested: &str) -> Self {
        let locale = negotiate(requested);
        Self {
            locale,
            primary: build_bundle(locale),
            fallback: build_bundle(FALLBACK),
        }
    }

    pub fn locale(&self) -> &'static str {
        self.locale
    }

    /// Formats `id`. A message missing everywhere returns the ID itself, so
    /// the gap is visible instead of silently empty.
    pub fn format(&self, id: &str, args: Option<&FluentArgs<'_>>) -> String {
        for bundle in [&self.primary, &self.fallback] {
            if let Some(pattern) = bundle.get_message(id).and_then(|m| m.value()) {
                let mut errors = Vec::new();
                let text = bundle.format_pattern(pattern, args, &mut errors);
                return text.into_owned();
            }
        }
        id.to_owned()
    }
}

fn build_bundle(locale: &str) -> FluentBundle<FluentResource> {
    let lang: LanguageIdentifier = locale
        .parse()
        .unwrap_or_else(|_| LanguageIdentifier::default());
    let mut bundle = FluentBundle::new_concurrent(vec![lang]);
    // Bidi isolation marks are only needed for RTL languages, which are not
    // supported yet (AGENTS.md); they would otherwise leak into plain text.
    bundle.set_use_isolating(false);
    for (l, _, src) in RESOURCES.iter().filter(|(l, _, _)| *l == locale) {
        debug_assert_eq!(*l, locale);
        // Resource syntax is verified by tests; a broken entry is skipped
        // rather than crashing the application.
        let res = FluentResource::try_new((*src).to_owned()).unwrap_or_else(|(res, _)| res);
        let _ = bundle.add_resource(res);
    }
    bundle
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn message_ids(src: &str) -> BTreeSet<String> {
        let res = fluent_syntax::parser::parse(src).expect("valid Fluent syntax");
        res.body
            .iter()
            .filter_map(|e| match e {
                fluent_syntax::ast::Entry::Message(m) => Some(m.id.name.to_owned()),
                fluent_syntax::ast::Entry::Term(t) => Some(format!("-{}", t.id.name)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn every_locale_has_the_same_message_ids() {
        let files: BTreeSet<&str> = RESOURCES.iter().map(|(_, f, _)| *f).collect();
        for file in files {
            let mut sets = RESOURCES
                .iter()
                .filter(|(_, f, _)| *f == file)
                .map(|(l, _, src)| (*l, message_ids(src)));
            let (base_locale, base) = sets.next().expect("at least one locale");
            for (locale, ids) in sets {
                let missing: Vec<_> = base.difference(&ids).collect();
                let extra: Vec<_> = ids.difference(&base).collect();
                assert!(
                    missing.is_empty() && extra.is_empty(),
                    "{locale}/{file} differs from {base_locale}: missing {missing:?}, extra {extra:?}"
                );
            }
        }
    }

    #[test]
    fn every_file_on_disk_is_embedded() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../locales");
        for locale_dir in std::fs::read_dir(&root).unwrap() {
            let locale_dir = locale_dir.unwrap().path();
            let locale = locale_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            for f in std::fs::read_dir(&locale_dir).unwrap() {
                let name = f.unwrap().file_name().to_string_lossy().into_owned();
                assert!(
                    RESOURCES.iter().any(|(l, n, _)| *l == locale && *n == name),
                    "locales/{locale}/{name} is not listed in RESOURCES"
                );
            }
        }
    }

    #[test]
    fn required_locales_are_present() {
        let s = supported_locales();
        assert!(s.contains(&"en") && s.contains(&"zh-CN"));
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiate("zh-CN"), "zh-CN");
        assert_eq!(negotiate("zh_CN"), "zh-CN");
        assert_eq!(negotiate("zh-Hans-CN"), "zh-CN");
        assert_eq!(negotiate("zh"), "zh-CN");
        assert_eq!(negotiate("en-GB"), "en");
        assert_eq!(negotiate("de-DE"), "en");
        assert_eq!(negotiate("not a tag!"), "en");
    }

    #[test]
    fn formats_with_arguments_and_plurals() {
        let en = Localizer::new("en-US");
        let mut args = FluentArgs::new();
        args.set("minutes", 1);
        assert_eq!(
            en.format("error-auth-locked", Some(&args)),
            "Too many failed attempts. Try again in 1 minute."
        );
        args.set("minutes", 15);
        assert!(
            en.format("error-auth-locked", Some(&args))
                .contains("15 minutes")
        );

        let zh = Localizer::new("zh-CN");
        assert_eq!(zh.format("connect-button", None), "连接");
        assert_eq!(
            zh.format("error-auth-locked", Some(&args)),
            "尝试失败次数过多，请 15 分钟后再试。"
        );
    }

    #[test]
    fn missing_message_returns_id() {
        let zh = Localizer::new("zh-CN");
        assert_eq!(zh.format("no-such-message", None), "no-such-message");
    }
}
