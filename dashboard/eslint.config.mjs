import tseslint from "typescript-eslint";

const SQL = "/^\\s*(SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|ALTER|DROP|GRANT)\\s/";

export default tseslint.config(
  { ignores: [".next/**", "node_modules/**", "next-env.d.ts"] },
  ...tseslint.configs.strict,
  {
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "no-restricted-syntax": [
        "error",
        {
          selector: ":matches(JSXAttribute[name.name='dangerouslySetInnerHTML'], Property[key.name='dangerouslySetInnerHTML'], Property[key.value='dangerouslySetInnerHTML'])",
          message: "Database text is untrusted: render it as text.",
        },
        { selector: `Literal[value=${SQL}], TemplateElement[value.raw=${SQL}]`, message: "SQL lives in src/db only." },
      ],
    },
  },
  {
    files: ["src/db/**", "tests/**"],
    rules: {
      "no-restricted-syntax": [
        "error",
        { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: "Render text as text." },
      ],
    },
  },
);
