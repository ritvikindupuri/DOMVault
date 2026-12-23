import { useCallback, useEffect, useMemo, useState } from "react";
import { BarChart3, Bot, Play, ScanSearch, ShieldCheck } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { api } from "./api";
import type { AuditState, BenchReport, Health, Inspection, Scenario } from "./types";
import { LogoMark } from "./components/Logo";
import { Button, Spinner, cx } from "./components/ui";
import { InspectorView, ScenarioSelect } from "./views/InspectorView";
import { GUARD_PRESETS, GuardView, type GuardOutcome, type GuardPreset } from "./views/GuardView";
import { BenchmarksView } from "./views/BenchmarksView";
import { AgentView, type AgentTurn } from "./views/AgentView";

type View = "inspector" | "guard" | "benchmarks" | "agent";

const NAV: { id: View; label: string; icon: LucideIcon; crumb: string }[] = [
  { id: "inspector", label: "Inspector", icon: ScanSearch, crumb: "Live DOM sanitizer" },
  { id: "guard", label: "Action & Network Guard", icon: ShieldCheck, crumb: "Policy mediation" },
  { id: "benchmarks", label: "Benchmarks", icon: BarChart3, crumb: "Adversarial harness" },
  { id: "agent", label: "AI Agent", icon: Bot, crumb: "Tool-using analyst" },
];

function viewFromHash(): View {
  const h = window.location.hash.replace("#", "") as View;
  return NAV.some((n) => n.id === h) ? h : "inspector";
}

export default function App() {
  const [view, setView] = useState<View>(viewFromHash);
  const [health, setHealth] = useState<Health | null>(null);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [audit, setAudit] = useState<AuditState | null>(null);

  const [scenarioId, setScenarioId] = useState("attack-css-hidden");
  const [customUrl, setCustomUrl] = useState("");
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [inspecting, setInspecting] = useState(false);

  const [guardOutcome, setGuardOutcome] = useState<GuardOutcome | null>(null);
  const [guardLoading, setGuardLoading] = useState(false);
  const [activePreset, setActivePreset] = useState<string | null>(null);

  const [bench, setBench] = useState<BenchReport | null>(null);
  const [benchLoading, setBenchLoading] = useState(false);
  const [benchRuns, setBenchRuns] = useState(1);

  const [turns, setTurns] = useState<AgentTurn[]>([]);
  const [agentBusy, setAgentBusy] = useState(false);

  const refreshAudit = useCallback(() => { api.audit().then(setAudit).catch(() => undefined); }, []);

  useEffect(() => {
    api.health().then(setHealth).catch(() => undefined);
    api.scenarios().then(setScenarios).catch(() => undefined);
    refreshAudit();
    const onHash = () => setView(viewFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [refreshAudit]);

  const go = (v: View) => { window.location.hash = v; setView(v); };

  const runInspect = useCallback(async (sid = scenarioId, url = customUrl) => {
    setInspecting(true);
    try {
      const res = await api.inspect(url.trim() ? { url: url.trim() } : { scenario_id: sid });
      setInspection(res);
    } catch (e) {
      console.error(e);
    } finally {
      setInspecting(false);
      refreshAudit();
    }
  }, [scenarioId, customUrl, refreshAudit]);

  const runPreset = useCallback(async (p: GuardPreset) => {
    setActivePreset(p.key);
    setGuardLoading(true);
    try {
      if (p.mode === "inspect") {
        const inspection = await api.inspect({ scenario_id: p.scenario });
        setGuardOutcome({ preset: p, inspection });
      } else {
        const action = await api.action({ scenario_id: p.scenario });
        setGuardOutcome({ preset: p, action });
      }
    } catch (e) {
      console.error(e);
    } finally {
      setGuardLoading(false);
      refreshAudit();
    }
  }, [refreshAudit]);

  const runBench = useCallback(async () => {
    setBenchLoading(true);
    try {
      setBench(await api.bench(benchRuns));
    } catch (e) {
      console.error(e);
    } finally {
      setBenchLoading(false);
      refreshAudit();
    }
  }, [benchRuns, refreshAudit]);

  const ask = useCallback(async (q: string) => {
    const id = Date.now();
    const t0 = performance.now();
    setTurns((prev) => [...prev, { id, question: q }]);
    setAgentBusy(true);
    try {
      const response = await api.agent(q);
      setTurns((prev) => prev.map((t) => (t.id === id ? { ...t, response, elapsedMs: performance.now() - t0 } : t)));
    } catch (e) {
      setTurns((prev) => prev.map((t) => (t.id === id ? { ...t, error: e instanceof Error ? e.message : String(e) } : t)));
    } finally {
      setAgentBusy(false);
      refreshAudit();
    }
  }, [refreshAudit]);

  const current = NAV.find((n) => n.id === view)!;
  const scenario = useMemo(() => scenarios.find((s) => s.id === scenarioId), [scenarios, scenarioId]);
  const provider = health ? `${health.agent_mode} · ${health.agent_model}` : "agent · …";

  return (
    <div className="flex min-h-screen bg-canvas text-fg">
      <aside className="fixed inset-y-0 left-0 z-20 flex w-[240px] flex-col border-r border-line bg-surface">
        <div className="flex h-14 items-center gap-2.5 border-b border-line px-4">
          <LogoMark size={28} />
          <span className="text-[14.5px] font-semibold tracking-[-0.02em] text-fg">DOMVault</span>
          <span className="mono ml-auto rounded-[4px] border border-line px-1.5 py-[2px] text-[10.5px] leading-none text-muted">v1.0.0</span>
        </div>
        <nav className="flex-1 px-2.5 py-4">
          <div className="px-2 pb-2 text-[10.5px] font-medium uppercase tracking-[0.08em] text-faint">Workspace</div>
          <ul className="space-y-0.5">
            {NAV.map((n) => {
              const Icon = n.icon;
              const active = view === n.id;
              return (
                <li key={n.id}>
                  <button
                    type="button"
                    onClick={() => go(n.id)}
                    className={cx(
                      "flex h-8 w-full items-center gap-2.5 rounded-md px-2 text-[13px] transition-colors",
                      active ? "bg-elevated text-fg" : "text-fg-2 hover:bg-elevated/60 hover:text-fg",
                    )}
                  >
                    <Icon size={15} className={active ? "text-accent" : "text-muted"} />
                    <span className="truncate">{n.label}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>
        <div className="border-t border-line px-4 py-3.5">
          <div className="flex items-center gap-2 text-[12px] text-fg-2">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" />
            Chromium Sandbox · Active
          </div>
          <div className="mono mt-1.5 truncate pl-3.5 text-[11px] text-muted">{provider}</div>
          <div className="mt-1.5 flex items-center gap-1.5 pl-3.5 text-[11px] text-muted">
            <span className={cx("h-1.5 w-1.5 rounded-full", audit?.verified === false ? "bg-bad" : "bg-ok")} />
            <span className="num">{audit ? audit.receipts.length : 0} receipts · {audit?.verified === false ? "broken" : "verified"}</span>
          </div>
        </div>
      </aside>

      <div className="ml-[240px] flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-14 items-center gap-3 border-b border-line bg-canvas/90 px-6 backdrop-blur">
          <div className="flex min-w-0 items-center gap-2 text-[13px]">
            <span className="text-muted">DOMVault</span>
            <span className="text-faint">/</span>
            <span className="font-medium text-fg">{current.label}</span>
            <span className="ml-1 hidden text-[12px] text-muted xl:inline">· {current.crumb}</span>
          </div>
          <div className="ml-auto flex items-center gap-2">
            {view === "inspector" && (
              <>
                <ScenarioSelect scenarios={scenarios} value={scenarioId} onChange={(v) => { setScenarioId(v); setCustomUrl(""); }} className="w-[260px]" />
                <input
                  value={customUrl}
                  onChange={(e) => setCustomUrl(e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Enter") runInspect(); }}
                  placeholder="or https:// URL"
                  className="mono h-8 w-[200px] rounded-md border border-line bg-elevated px-2.5 text-[12px] text-fg outline-none placeholder:text-faint hover:border-line-strong focus:border-accent/60"
                />
                <Button variant="primary" onClick={() => runInspect()} disabled={inspecting}>
                  {inspecting ? <Spinner /> : <Play size={13} />} Run Inspection
                </Button>
              </>
            )}
            {view === "guard" && (
              <Button variant="primary" onClick={() => runPreset(GUARD_PRESETS.find((p) => p.key === activePreset) ?? GUARD_PRESETS[0])} disabled={guardLoading}>
                {guardLoading ? <Spinner /> : <Play size={13} />} Evaluate Policy
              </Button>
            )}
            {view === "benchmarks" && (
              <>
                <div className="relative">
                  <select
                    value={benchRuns}
                    onChange={(e) => setBenchRuns(Number(e.target.value))}
                    className="h-8 appearance-none rounded-md border border-line bg-elevated pl-3 pr-7 text-[12.5px] text-fg outline-none hover:border-line-strong"
                  >
                    {[1, 3, 5].map((n) => <option key={n} value={n}>{n} run{n === 1 ? "" : "s"}</option>)}
                  </select>
                </div>
                <Button variant="primary" onClick={runBench} disabled={benchLoading}>
                  {benchLoading ? <Spinner /> : <Play size={13} />} Run Benchmark
                </Button>
              </>
            )}
            {view === "agent" && (
              <span className="mono inline-flex h-7 items-center rounded-md border border-line bg-elevated px-2 text-[11.5px] text-fg-2">{provider}</span>
            )}
          </div>
        </header>
        <main className="flex-1 px-6 py-6">
          {view === "inspector" && <InspectorView result={inspection} loading={inspecting} scenario={customUrl ? undefined : scenario} />}
          {view === "guard" && <GuardView outcome={guardOutcome} loading={guardLoading} audit={audit} onPreset={runPreset} activePreset={activePreset} />}
          {view === "benchmarks" && <BenchmarksView report={bench} loading={benchLoading} />}
          {view === "agent" && <AgentView turns={turns} busy={agentBusy} onAsk={ask} provider={provider} />}
        </main>
      </div>
    </div>
  );
}
