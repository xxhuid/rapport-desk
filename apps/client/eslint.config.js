import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "src-tauri"] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  reactHooks.configs.flat.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: { globals: globals.browser },
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      // AGENTS.md "多语言": no user-visible text in code; use Fluent IDs.
      "no-restricted-syntax": [
        "error",
        {
          selector: String.raw`JSXText[value=/\S/]`,
          message:
            "User-visible text must come from locales/*.ftl (use <Localized> or l10n.getString).",
        },
      ],
    },
  },
);
