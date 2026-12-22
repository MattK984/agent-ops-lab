import { databaseAnswers } from "@/db";

export const dynamic = "force-dynamic";

export async function GET(): Promise<Response> {
  return (await databaseAnswers()) ? new Response("ok") : new Response("unavailable", { status: 503 });
}
