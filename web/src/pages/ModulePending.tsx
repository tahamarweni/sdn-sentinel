import { CircleDashed } from "lucide-react";

import { Badge } from "../components/ui";
import type { ModuleDef } from "../modules";

// Shown for a module whose backend is not delivered yet. Deliberately shows
// no numbers: the platform never displays invented data.
export function ModulePending({ module }: { module: ModuleDef }) {
  return (
    <div className="grid min-h-[60vh] place-items-center">
      <div className="panel max-w-lg p-8 text-center">
        <div className="mx-auto grid size-12 place-items-center rounded-xl bg-surface-3 ring-1 ring-line-strong">
          <module.icon className="size-6 text-ink-2" />
        </div>
        <h1 className="mt-4 text-xl font-semibold">{module.title}</h1>
        <p className="mt-2 text-sm text-ink-2">{module.summary}</p>
        <div className="mt-5 flex justify-center">
          <Badge>
            <CircleDashed className="size-3" /> DELIVERED IN PHASE {module.phase}
          </Badge>
        </div>
        <p className="mt-4 text-xs text-ink-3">
          This module goes live once its data comes from the running lab, with recorded evidence.
        </p>
      </div>
    </div>
  );
}
