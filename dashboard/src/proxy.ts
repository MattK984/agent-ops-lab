import { NextResponse, type NextRequest } from "next/server";
import { databaseAnswers } from "@/db";

const ASSET = /^\/_next\//;

function policy(nonce: string): string {
  // The tools of `next dev` need eval and inline styles. The built app gets the strict policy.
  const dev = process.env.NODE_ENV === "development";
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' ${dev ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
}

/** In front of every path: only GET and HEAD, the security headers, and 503 without a database
 * (Next cannot send that status from a rendered page). */
export async function proxy(request: NextRequest): Promise<NextResponse> {
  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
  const csp = policy(nonce);
  const secured = (response: NextResponse): NextResponse => {
    response.headers.set("Content-Security-Policy", csp);
    return response;
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    return secured(new NextResponse("Method not allowed", { status: 405, headers: { Allow: "GET, HEAD" } }));
  }
  const { pathname } = request.nextUrl;
  if (pathname !== "/healthz" && !ASSET.test(pathname) && !(await databaseAnswers())) {
    const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>CVE triage</title><style nonce="${nonce}">body{margin:3rem 2rem;font:1.1rem sans-serif;background:#d9dddd;color:#1b2124}</style></head><body><h1>The database does not answer.</h1></body></html>`;
    return secured(
      new NextResponse(page, { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } }),
    );
  }
  const headers = new Headers(request.headers);
  headers.set("Content-Security-Policy", csp); // Next reads the nonce for its own scripts from here
  return secured(NextResponse.next({ request: { headers } }));
}
