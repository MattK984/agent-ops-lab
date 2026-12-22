/** Runs once before the server answers: wrong settings, an unreadable inventory or a role that can
 * write stop the start. An unreachable database does not; the pages answer 503 until it is back. */
export async function register(): Promise<void> {
  if (process.env["NEXT_RUNTIME"] !== "nodejs" || process.env["NEXT_PHASE"] === "phase-production-build") return;
  const { start } = await import("@/lib/start");
  await start();
}
