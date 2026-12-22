"use client";

import { useEffect, useState } from "react";
import { Link } from "@/components/Link";
import { useRouter } from "next/navigation";
import { useApi } from "@/lib/useApi";
import { PageHeader } from "@/components/PageHeader";
import { Tabs } from "@/components/Tabs";
import { useAuth } from "@/components/AuthProvider";
import { can, type RolesResponse } from "@/lib/roles";
import { UsersTab } from "@/components/users/UsersTab";
import { AuditTab } from "@/components/users/AuditTab";
import { useT } from "@/i18n";

type TabId = "users" | "audit";

/** 403-Seite bei direktem Aufruf ohne Recht. Der Server verweigert die Daten ohnehin. */
function Forbidden() {
  const t = useT();
  return (
    <div className="max-w-prose py-2">
      <div role="alert" className="border-l-2 border-crit bg-crit-soft px-3 py-2">
        <h1 className="font-semibold text-crit">{t("auth.users.forbidden.title")}</h1>
        <p className="mt-1 text-fg">{t("auth.users.forbidden.text")}</p>
      </div>
      <p className="mt-3">
        <Link href="/">{t("auth.users.forbidden.back")}</Link>
      </p>
    </div>
  );
}

export default function UsersPage() {
  const t = useT();
  const TABS = [
    { id: "users", label: t("auth.users.tab.users") },
    { id: "audit", label: t("auth.users.tab.audit") },
  ] as const;
  const { me } = useAuth();
  const allowed = can(me.permissions, "users.manage");
  // Nur mit Recht laden (der Server würde sonst mit 403 antworten).
  const roles = useApi<RolesResponse>(allowed ? "/roles" : null);
  const [tab, setTab] = useState<TabId>("users");
  const router = useRouter();
  // OIDC liegt jetzt unter Einstellungen: alte Lesezeichen auf /users#oidc führen dorthin.
  useEffect(() => {
    const go = () => {
      if (window.location.hash === "#oidc") router.replace("/settings#oidc");
    };
    go();
    window.addEventListener("hashchange", go);
    return () => window.removeEventListener("hashchange", go);
  }, [router]);
  if (!allowed) return <Forbidden />;

  return (
    <>
      <PageHeader title={t("auth.users.tab.users")} />
      <Tabs label={t("auth.users.tabs")} tabs={TABS} value={tab} onChange={setTab}>
        {tab === "users" ? <UsersTab roles={roles.data} /> : <AuditTab />}
      </Tabs>
    </>
  );
}
