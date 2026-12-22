import Markdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";

function isNvd(href: string | undefined): boolean {
  if (!href || !URL.canParse(href)) return false;
  const url = new URL(href);
  return url.origin === "https://nvd.nist.gov" && url.username === "" && url.password === "";
}

const COMPONENTS: Components = {
  // The digest quotes third-party text: only links to NVD stay links, and nothing is loaded.
  a: ({ href, children }) => (isNvd(href) ? <a href={href}>{children}</a> : <span>{children}</span>),
  img: ({ alt }) => <span>{alt}</span>,
  input: () => null,
  table: ({ children }) => (
    <div className="scroll" tabIndex={0} role="region" aria-label="Table from the digest">
      <table>{children}</table>
    </div>
  ),
  h1: ({ children }) => <h2>{children}</h2>,
  h2: ({ children }) => <h3>{children}</h3>,
  h3: ({ children }) => <h4>{children}</h4>,
};

/** The stored digest. Raw HTML stays text: react-markdown never parses it without a plugin. */
export function Digest({ markdown }: { markdown: string }) {
  return (
    <div className="digest">
      <Markdown remarkPlugins={[remarkGfm]} components={COMPONENTS}>
        {markdown}
      </Markdown>
    </div>
  );
}
