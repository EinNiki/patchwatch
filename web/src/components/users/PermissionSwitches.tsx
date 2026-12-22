"use client";

import { Switch } from "@/components/Controls";
import { dependents, type PermGroup } from "@/lib/roles";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

/**
 * Rechte als Schalter, nach Gruppen. Einschalten nimmt Voraussetzungen mit, Ausschalten abhängige Rechte (Logik in `lib/roles`).
 * `grantable`: Rechte, die der Ausführende selbst hat; alle anderen sind gesperrt (nur eigene Rechte vergeben). `locked`: alles gesperrt.
 */
export function PermissionSwitches({
  groups,
  value,
  grantable,
  locked = false,
  lockedReason,
  onToggle,
}: {
  groups: readonly PermGroup[];
  value: readonly string[];
  grantable: readonly string[];
  locked?: boolean;
  lockedReason?: string;
  onToggle: (name: string, on: boolean) => void;
}) {
  const t = useT();
  return (
    <div className="flex flex-col gap-3">
      {groups.map((g) => (
        <fieldset key={g.title} className="m-0 min-w-0 border-0 p-0">
          <legend className="mb-0.5 p-0 text-xs font-semibold text-fg2">{translateServer(g.title)}</legend>
          <div className="flex flex-col divide-y divide-line">
            {g.permissions.map((p) => {
              const on = value.includes(p.name);
              const own = grantable.includes(p.name);
              const dep = on ? dependents(p.name, value, groups) : [];
              const reason = locked ? lockedReason : !own ? t("auth.perm.notOwn") : undefined;
              const notes = [p.sensitive ? t("auth.perm.sensitive") : null, dep.length > 0 ? t(dep.length === 1 ? "auth.perm.dependents.one" : "auth.perm.dependents.other", { n: dep.length }) : null, reason ?? null].filter(Boolean);
              return (
                <Switch
                  key={p.name}
                  label={translateServer(p.label)}
                  hint={translateServer(p.description)}
                  note={notes.length > 0 ? notes.join(" ") : undefined}
                  className="pr-4"
                  checked={on}
                  disabled={locked || !own}
                  onChange={(e) => onToggle(p.name, e.target.checked)}
                />
              );
            })}
          </div>
        </fieldset>
      ))}
    </div>
  );
}
