import { databaseAnswers, getDb } from "@/db";
import { readConfig } from "@/lib/config";
import { loadInventory } from "@/lib/inventory";

export async function start(): Promise<void> {
  try {
    const config = readConfig();
    loadInventory(config.inventoryPath);
    if (config.source === "sample") await getDb();
  } catch (error) {
    console.error(`dashboard: refusing to start: ${error instanceof Error ? error.message : "unknown error"}`);
    process.exit(1);
  }
  // ops/dashboard.sh waits for one of these two lines.
  if (await databaseAnswers()) console.log(`dashboard: ready, data=${readConfig().source}`);
  else console.log("dashboard: started without a database, pages answer 503 until it is back");
}
