import { redirect } from "next/navigation";

/** Die Paketübersicht ist in „Software“ aufgegangen (gleiche Daten, mit Sicherheitslage). */
export default function PackagesRedirect() {
  redirect("/software");
}
