import type {
  ActionResult,
  AgentResponse,
  AuditState,
  BenchReport,
  Health,
  Inspection,
  Scenario,
} from "./types";

async function get<T>(path: string): Promise<T> {
  const r = await fetch(path);
  if (!r.ok) throw new Error(`${path} failed (${r.status})`);
  return (await r.json()) as T;
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) throw new Error((data && data.error) || `${path} failed (${r.status})`);
  return data as T;
}

export const api = {
  health: () => get<Health>("/api/health"),
  scenarios: () => get<{ scenarios: Scenario[] }>("/api/scenarios").then((d) => d.scenarios),
  audit: () => get<AuditState>("/api/audit"),
  inspect: (body: { scenario_id?: string; url?: string }) => post<Inspection>("/api/inspect", body),
  action: (body: { scenario_id: string; selector?: string; action_type?: string }) =>
    post<ActionResult>("/api/action", body),
  bench: (runs = 1) => post<BenchReport>("/api/bench", { runs }),
  agent: (question: string) => post<AgentResponse>("/api/agent", { question }),
};
