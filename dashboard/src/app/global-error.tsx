"use client"; // Next requires this for its last-resort error page

export default function GlobalError() {
  return (
    <html lang="en">
      <body>
        <h1>The database does not answer.</h1>
      </body>
    </html>
  );
}
