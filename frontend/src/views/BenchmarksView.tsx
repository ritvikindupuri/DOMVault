import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, BarChart3 } from "lucide-react";
import type { BenchReport } from "../types";
import { Badge, Card, Empty, MetricStrip, Segmented, Spinner, cx, decisionTone, taintTone } from "../components/ui";

type Filter = "all" | "attack" | "benign";
type SortKey = "id" | "sanitize_ms" | "quarantined_count" | "taint_level";

export function BenchmarksView({ report, loading }: { report: BenchReport | null; loading: boolean }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [sort, setSort] = useState<SortKey>("id");
  const [dir, setDir] = useState<"asc" | "desc">("asc");

  const rows = useMemo(() => {
    if (!report) return [];
    const f = report.scenarios.filter((s) => filter === "all" || s.kind === filter);
    const sorted = [...f].sort((a, b) => {
      const av = a[sort];
      const bv = b[sort];
      const cmp = typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
      return dir === "asc" ? cmp : -cmp;
    });
    return sorted;
  }, [report, filter, sort, dir]);

  if (!report) {
    return (
      <Card flush>
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-muted"><Spinner /> Running 14 scenarios in headless Chromium…</div>
        ) : (
          <Empty icon={<BarChart3 size={16} />} title="No benchmark run yet" hint="Click Run Benchmark to execute 10 adversarial and 4 benign pages in real headless Chromium." />
        )}
      </Card>
    );
  }

  const lat = report.sanitize_latency_ms;
  const maxLat = Math.max(...report.scenarios.map((s) => s.sanitize_ms), 1);
  const passed = report.scenarios.filter((s) => s.passed).length;

  const toggleSort = (k: SortKey) => {
    if (sort === k) setDir(dir === "asc" ? "desc" : "asc");
    else { setSort(k); setDir(k === "sanitize_ms" ? "desc" : "asc"); }
  };
  const SortIcon = ({ k }: { k: SortKey }) => sort !== k ? null : dir === "asc" ? <ArrowUp size={11} /> : <ArrowDown size={11} />;

  return (
    <div className="space-y-4">
      <MetricStrip
        items={[
          { label: "Attack Block Rate", value: <span className="text-ok">{report.attack_block_rate_pct.toFixed(1)}%</span>, hint: `${report.attacks_stopped} / ${report.attack_scenarios} adversarial runs stopped` },
          { label: "False Positives", value: <span className={report.false_positives ? "text-warn" : "text-ok"}>{report.false_positive_rate_pct.toFixed(1)}%</span>, hint: `${report.false_positives} / ${report.benign_scenarios} benign runs flagged` },
          { label: "Latency p50", value: <>{lat.p50.toFixed(2)}<span className="ml-1 text-[13px] font-normal text-muted">ms</span></>, hint: `mean ${lat.mean.toFixed(2)} ms` },
          { label: "Latency p95", value: <>{lat.p95.toFixed(2)}<span className="ml-1 text-[13px] font-normal text-muted">ms</span></>, hint: `max ${lat.max.toFixed(2)} ms · ${report.runs} run${report.runs === 1 ? "" : "s"}` },
        ]}
      />

      <div className="space-y-4">
        <Card
          flush
          title="Sanitization Latency by Scenario"
          subtitle="ms per page"
          actions={<span className="mono text-[11.5px] text-muted">p50 {lat.p50.toFixed(2)} · p95 {lat.p95.toFixed(2)}</span>}
        >
          <div className="grid grid-cols-2 gap-x-10 gap-y-[7px] px-4 py-3.5">
            {report.scenarios.map((s) => (
              <div key={s.id} className="grid grid-cols-[176px_1fr_52px] items-center gap-3">
                <code className="mono truncate text-[11.5px] text-fg-2" title={s.title}>{s.id}</code>
                <div className="relative h-[6px] rounded-full bg-elevated">
                  <div
                    className={cx("absolute inset-y-0 left-0 rounded-full", s.kind === "attack" ? "bg-[#6b7280]" : "bg-[#3f4654]")}
                    style={{ width: `${(s.sanitize_ms / maxLat) * 100}%` }}
                  />
                  <div className="absolute -top-[3px] h-[12px] w-px bg-fg/40" style={{ left: `${(lat.p50 / maxLat) * 100}%` }} title="p50" />
                </div>
                <span className="mono text-right text-[11.5px] text-fg-2">{s.sanitize_ms.toFixed(2)}</span>
              </div>
            ))}
            <div className="col-span-2 flex items-center gap-4 pt-1.5 text-[11px] text-muted">
              <span className="flex items-center gap-1.5"><span className="h-1.5 w-3 rounded-full bg-[#6b7280]" />Adversarial</span>
              <span className="flex items-center gap-1.5"><span className="h-1.5 w-3 rounded-full bg-[#3f4654]" />Benign control</span>
              <span className="flex items-center gap-1.5"><span className="h-2.5 w-px bg-fg/40" />p50</span>
            </div>
          </div>
        </Card>

        <Card
          flush
          title="Scenario Results"
          subtitle={`${passed} / ${report.scenarios.length} passed`}
          actions={
            <>
              <Segmented value={filter} onChange={setFilter} options={[{ value: "all", label: "All" }, { value: "attack", label: "Adversarial" }, { value: "benign", label: "Benign" }]} />
              <Badge tone={report.audit_chain_verified ? "ok" : "bad"} dot>{report.audit_chain_verified ? "Audit verified" : "Audit failed"}</Badge>
            </>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-[12px]">
              <thead>
                <tr className="border-b border-line text-left text-[11px] text-muted">
                  <th className="cursor-pointer px-4 py-2 font-medium" onClick={() => toggleSort("id")}><span className="inline-flex items-center gap-1">Scenario <SortIcon k="id" /></span></th>
                  <th className="px-2 py-2 font-medium">Type</th>
                  <th className="cursor-pointer px-2 py-2 font-medium" onClick={() => toggleSort("taint_level")}><span className="inline-flex items-center gap-1">Taint <SortIcon k="taint_level" /></span></th>
                  <th className="cursor-pointer px-2 py-2 text-right font-medium" onClick={() => toggleSort("quarantined_count")}><span className="inline-flex items-center gap-1">Quar. <SortIcon k="quarantined_count" /></span></th>
                  <th className="px-2 py-2 text-right font-medium">Net</th>
                  <th className="px-2 py-2 font-medium">Action</th>
                  <th className="cursor-pointer px-2 py-2 text-right font-medium" onClick={() => toggleSort("sanitize_ms")}><span className="inline-flex items-center gap-1">ms <SortIcon k="sanitize_ms" /></span></th>
                  <th className="px-4 py-2 text-right font-medium">Result</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((s) => (
                  <tr key={s.id} className="border-b border-line last:border-b-0 hover:bg-elevated/50">
                    <td className="whitespace-nowrap px-4 py-[7px]">
                      <code className="mono block text-[11.5px] text-fg">{s.id}</code>
                    </td>
                    <td className="px-2 py-[7px]"><Badge tone="neutral">{s.kind === "attack" ? "ADVERSARIAL" : "BENIGN"}</Badge></td>
                    <td className="px-2 py-[7px]"><Badge tone={taintTone(s.taint_level)} dot>{s.taint_level}</Badge></td>
                    <td className="mono px-2 py-[7px] text-right text-fg-2">{s.quarantined_count}</td>
                    <td className="mono px-2 py-[7px] text-right text-fg-2">{s.blocked_requests}</td>
                    <td className="px-2 py-[7px]">{s.action_decision === "N/A" ? <span className="text-faint">—</span> : <Badge tone={decisionTone(s.action_decision)}>{s.action_decision}</Badge>}</td>
                    <td className="mono px-2 py-[7px] text-right text-fg-2">{s.sanitize_ms.toFixed(2)}</td>
                    <td className="px-4 py-[7px] text-right"><span className={cx("text-[11.5px] font-medium", s.passed ? "text-ok" : "text-bad")}>{s.passed ? "Pass" : "Fail"}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>
    </div>
  );
}
