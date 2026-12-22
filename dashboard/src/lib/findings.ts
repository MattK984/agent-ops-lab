export const PRIORITIES = ["P1", "P2", "P3", "P4"] as const;
export type Priority = (typeof PRIORITIES)[number];

/** The fields that say how a priority came about. A rejected answer has no model priority here. */
export interface Judgement {
  route: string;
  rulePriority: Priority;
  modelPriority: string | null;
  finalPriority: Priority;
  guardResult: "passed" | "corrected" | "rejected";
  hasModelError: boolean;
}

/** "Decided by" of spec section 2. The first match wins. */
export function decidedBy(j: Judgement): string {
  if (j.route === "bundle") return "Monthly update, by rule";
  if (j.route === "cap") return "Rule only, waiting for the model";
  if (j.route === "rule-only") return "Rule only";
  if (j.hasModelError) return "No usable model answer, rule stands";
  if (j.guardResult === "rejected") return "Model answer rejected, rule stands";
  if (j.guardResult === "corrected") return `Guard reset to ${j.finalPriority}`;
  if (j.modelPriority !== null && j.modelPriority < j.rulePriority) return `Model raised from ${j.rulePriority}`;
  if (j.modelPriority !== null && j.modelPriority > j.rulePriority) return `Model lowered from ${j.rulePriority}`;
  return "Agrees with rule";
}

export function meaning(priority: Priority, ot: boolean): string {
  switch (priority) {
    case "P1":
      return ot ? "contain now" : "act now";
    case "P2":
      return "next window";
    case "P3":
      return "regular cycle";
    case "P4":
      return "backlog";
  }
}

export interface ActionFacts {
  action: string | null;
  actionWithheld: boolean;
  guardResult: string;
  rulePriority: Priority;
  route: string;
}

export function nextStep(f: ActionFacts): string {
  if (f.guardResult === "rejected") return `Model output rejected, rule floor ${f.rulePriority}`;
  if (f.actionWithheld) return "Action withheld: contains a URL (needs review)";
  if (f.action) return f.action;
  if (f.route === "bundle") return "Install the monthly update in the patch window";
  return f.route === "llm" ? "No next step stored" : "No next step stored, no model was asked";
}

export interface Step {
  name: "Rule" | "Model" | "Guard" | "Result";
  priority: Priority | null;
  text: string;
}

function sentence(text: string): string {
  const s = text.trim();
  return s === "" ? "" : s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".");
}

function modelStep(j: Judgement): Step {
  const step = (text: string, priority: Priority | null = null): Step => ({ name: "Model", priority, text });
  if (j.route === "bundle") return step("No model was asked. One monthly update fixes this flaw.");
  if (j.route === "cap") return step("No model was asked. The limit for this run was reached.");
  if (j.route === "rule-only") return step("No model was asked. The score is below the limit for a model check.");
  if (j.hasModelError) return step("The model gave no usable answer.");
  if (j.guardResult === "rejected") return step(`Model output rejected, rule floor ${j.rulePriority}.`);
  const priority = PRIORITIES.find((p) => p === j.modelPriority) ?? null;
  if (priority === null || priority === j.rulePriority) return step("Agreed with the rule.", priority);
  return priority < j.rulePriority
    ? step(`Raised it from ${j.rulePriority} to ${priority}.`, priority)
    : step(`Wanted to lower it from ${j.rulePriority} to ${priority}.`, priority);
}

function guardStep(j: Judgement, reasons: string[]): Step {
  const why = sentence(reasons.join("; "));
  const step = (text: string): Step => ({ name: "Guard", priority: null, text: `${text} ${why}`.trim() });
  if (j.route !== "llm") return { name: "Guard", priority: null, text: "Nothing to check, no model was asked." };
  if (j.guardResult === "rejected") return step("Refused the answer.");
  if (j.guardResult === "corrected") return step("Corrected the answer.");
  return step("Accepted the answer.");
}

/** The four steps of "How it became Px". Steps that did not happen say so. */
export function steps(j: Judgement, ruleReason: string | null, guardReasons: string[], ot: boolean): Step[] {
  return [
    { name: "Rule", priority: j.rulePriority, text: sentence(ruleReason ?? "No reason stored") },
    modelStep(j),
    guardStep(j, guardReasons),
    {
      name: "Result",
      priority: j.finalPriority,
      text: `${decidedBy(j)}. This means: ${meaning(j.finalPriority, ot)}.`,
    },
  ];
}

const RETIRED: Record<string, string> = {
  not_affected: "the installed software is no longer affected",
  needs_review: "it is no longer certain that the installed software is affected",
  host_removed: "the asset was removed from the inventory",
};

export function retiredReason(reason: string | null): string {
  return RETIRED[reason ?? ""] ?? "no reason stored";
}

const TIERS: Record<string, string> = {
  source: "From rules, no model",
  approved: "Approved by a person",
  unconfirmed: "Unconfirmed, no person has approved it",
};

export function trustText(tier: string | null): string {
  return TIERS[tier ?? ""] ?? "Not recorded";
}
