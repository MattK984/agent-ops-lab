import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { Digest } from "@/components/digest";
import { Facts } from "@/components/parts";
import { Shell } from "@/components/shell";
import { getDb } from "@/db";
import { digestOf, runById } from "@/db/queries";
import { cost, dateTime, duration } from "@/lib/format";
import { parseRunId } from "@/lib/params";

export async function generateMetadata({ params }: PageProps<"/runs/[id]">): Promise<Metadata> {
  const id = parseRunId((await params).id);
  return { title: id === null ? "Not found" : `Run ${id}` };
}

export default async function RunPage({ params }: PageProps<"/runs/[id]">) {
  const id = parseRunId((await params).id);
  if (id === null) notFound();
  const db = await getDb();
  const run = await runById(db, id);
  if (run === null) notFound();
  const markdown = await digestOf(db, id);
  return (
    <Shell>
      <h1>Run {run.id}</h1>
      <Facts
        rows={[
          ["Status", run.status],
          ["Started", dateTime(run.startedAt)],
          ["Finished", run.finishedAt ? dateTime(run.finishedAt) : null],
          ["Duration", run.finishedAt ? duration(run.startedAt, run.finishedAt) : null],
          ["Cost", run.status === "ok" ? cost(run.costUsd) : null],
        ]}
      />
      <section className="panel">{markdown === null ? <p>No digest stored</p> : <Digest markdown={markdown} />}</section>
    </Shell>
  );
}
