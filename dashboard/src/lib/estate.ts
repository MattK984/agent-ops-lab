import { cache } from "react";
import { readConfig } from "@/lib/config";
import { loadInventory, type Inventory } from "@/lib/inventory";

/** The inventory, read once per request, so an edited file shows without a restart. */
export const getInventory = cache((): Inventory => loadInventory(readConfig().inventoryPath));
