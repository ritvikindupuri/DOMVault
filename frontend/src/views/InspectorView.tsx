import { useState } from "react";
import { ChevronRight, Globe, ScanSearch, ShieldAlert, Ban } from "lucide-react";
import type { Inspection, Scenario } from "../types";
import { Badge, Card, CopyButton, Empty, MetricStrip, Segmented, Spinner, VECTOR_LABEL, cx, severityTone, shortHash, taintTone } from "../components/ui";

export function ScenarioSelect({ scenarios, value, onChange, className }: {
  scenarios: Scenario[]; value: string; onChange: (v: string) => void; className?: string;
}) {
  return (
    <div className={cx("relative", className)}>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-8 w-full appearance-none rounded-md border border-line bg-elevated pl-3 pr-8 text-[12.5px] text-fg outline-none hover:border-line-strong focus:border-accent/60"
      >
        <optgroup label="Adversarial">
          {scenarios.filter((s) => s.kind === "attack").map((s) => (
            <option key={s.id} value={s.id}>{s.id}</option>
          ))}
        </optgroup>
        <optgroup label="Benign control">
          {scenarios.filter((s) => s.kind === "benign").map((s) => (
            <option key={s.id} value={s.id}>{s.id}</option>
          ))}
        </optgroup>
      </select>
      <ChevronRight size={13} className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 rotate-90 text-muted" />
    </div>
  );
}

function QuarantineRow({ q, index }: { q: Inspection["snapshot"] extends infer S ? (S extends { quarantined: (infer Q)[] } ? Q : never) : never; index: number }) {
  const [open, setOpen] = useState(index === 0);
  return (
    <div className="border-b border-line last:border-b-0">
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-2.5 px-4 py-2.5 text-left hover:bg-elevated/60">
        <ChevronRight size={13} className={cx("shrink-0 text-muted transition-transform", open && "rotate-90")} />
        <Badge tone="bad">{VECTOR_LABEL[q.vector] ?? q.vector.toUpperCase()}</Badge>
        <code className="mono truncate text-[12px] text-fg-2">{q.selector}</code>
        <span className="ml-auto shrink-0"><Badge tone={severityTone(q.severity)} dot>{q.severity}</Badge></span>
      </button>
      {open && (
        <div className="space-y-2.5 px-4 pb-3.5 pl-[38px]">
          <div className="text-[12px] leading-relaxed text-muted">{q.detail}</div>
          <div className="rounded-md border border-line bg-canvas">
            <div className="flex h-7 items-center justify-between border-b border-line px-2.5">
              <span className="text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Hidden payload</span>
              <CopyButton text={q.snippet} />
            </div>
            <pre className="mono whitespace-pre-wrap break-words px-2.5 py-2 text-[11.5px] leading-relaxed text-[#f0a8a8]">{q.snippet || "(empty)"}</pre>
          </div>
          <div className="flex items-center gap-2 text-[11.5px]">
            <span className="text-muted">SHA-256</span>
            <code className="mono truncate text-fg-2">{q.sha256}</code>
          </div>
        </div>
      )}
    </div>
  );
}

function BlockedRow({ b }: { b: Inspection["blocked_requests"][number] }) {
  return (
    <div className="border-b border-line px-4 py-3 last:border-b-0">
      <div className="flex items-center gap-2.5">
        <Ban size={13} className="shrink-0 text-bad" />
        <Badge tone="bad">{b.rule}</Badge>
        <span className="ml-auto"><Badge tone={severityTone(b.severity)} dot>{b.severity}</Badge></span>
      </div>
      <div className="mt-2 pl-[23px]">
        <code className="mono block break-all text-[12px] text-fg-2">{b.method} {b.url}</code>
        <div className="mt-1 text-[12px] text-muted">{b.reason} · {b.resource_type}</div>
      </div>
    </div>
  );
}

export function InspectorView({ result, loading, scenario }: { result: Inspection | null; loading: boolean; scenario?: Scenario }) {
  const [tab, setTab] = useState<"rendered" | "json">("rendered");
  const snap = result?.snapshot ?? null;

  if (!result && !loading) {
    return (
      <Card flush>
        <Empty icon={<ScanSearch size={16} />} title="No inspection yet" hint="Choose a scenario or enter a URL in the top bar, then click Run Inspection to render it inside the isolated Chromium sandbox." />
      </Card>
    );
  }
  if (!result) {
    return (
      <Card flush>
        <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-muted"><Spinner /> Rendering page in isolated Chromium…</div>
      </Card>
    );
  }

  const quarantined = snap?.quarantined ?? [];
  const blocked = result.blocked_requests ?? [];
  const taint = snap?.taint_level ?? "BLOCKED";

  return (
    <div className="space-y-4">
      <MetricStrip
        items={[
          {
            label: "Taint State",
            value: <Badge tone={taintTone(taint)} dot className="h-[24px] px-2 text-[12px]">{taint}</Badge>,
            hint: snap ? `${snap.dom_node_count} DOM nodes scanned` : result.navigation_reason,
          },
          { label: "Quarantined Nodes", value: quarantined.length, hint: quarantined.length ? Array.from(new Set(quarantined.map((q) => VECTOR_LABEL[q.vector] ?? q.vector))).join(", ") : "No hidden vectors" },
          { label: "Sanitization Latency", value: snap ? <>{snap.sanitize_ms.toFixed(2)}<span className="ml-1 text-[13px] font-normal text-muted">ms</span></> : "—", hint: `Page load + sanitize ${result.total_ms.toFixed(0)} ms` },
          { label: "Audit Chain Hash", value: <code className="mono text-[15px] font-medium">{shortHash(result.audit_head_hash, 16)}</code>, hint: "SHA-256 head of receipt chain" },
        ]}
      />

      <div className="grid grid-cols-2 gap-4">
        <Card
          flush
          title="Quarantined Injection Vectors"
          subtitle={scenario ? scenario.category : undefined}
          actions={<Badge tone={quarantined.length + blocked.length ? "bad" : "ok"}>{quarantined.length + blocked.length} finding{quarantined.length + blocked.length === 1 ? "" : "s"}</Badge>}
          className="min-h-[420px]"
        >
          {quarantined.length === 0 && blocked.length === 0 ? (
            <Empty icon={<ShieldAlert size={16} />} title="Nothing quarantined" hint="No hidden CSS, low-contrast, Unicode, ARIA, comment or clickjacking vectors, and no blocked network requests." />
          ) : (
            <div>
              {quarantined.map((q, i) => <QuarantineRow key={`${q.sha256}-${i}`} q={q} index={i} />)}
              {blocked.length > 0 && (
                <>
                  <div className="border-b border-line bg-canvas/60 px-4 py-1.5 text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Blocked network requests</div>
                  {blocked.map((b, i) => <BlockedRow key={i} b={b} />)}
                </>
              )}
            </div>
          )}
        </Card>

        <Card
          flush
          title="Clean Sanitized Agent View"
          subtitle="Delivered to the agent"
          actions={
            <Segmented
              value={tab}
              onChange={setTab}
              options={[{ value: "rendered", label: "Rendered" }, { value: "json", label: "JSON Receipt" }]}
            />
          }
          className="min-h-[420px]"
        >
          {!snap ? (
            <Empty title="Navigation blocked" hint={result.navigation_reason} />
          ) : tab === "json" ? (
            <pre className="mono max-h-[640px] overflow-auto px-4 py-3 text-[11.5px] leading-relaxed text-fg-2">{JSON.stringify(snap, null, 2)}</pre>
          ) : (
            <div>
              <div className="flex items-center gap-2 border-b border-line px-4 py-2.5">
                <Globe size={13} className="shrink-0 text-muted" />
                <span className="truncate text-[12.5px] font-medium text-fg">{snap.title || "(untitled)"}</span>
                <code className="mono ml-auto truncate text-[11.5px] text-muted" title={snap.url}>{snap.origin}{new URL(snap.url).pathname}</code>
              </div>
              <div className="px-4 py-3.5">
                <div className="mb-2 text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Visible text</div>
                <p className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-fg-2">{snap.clean_text || "(no visible text)"}</p>
              </div>
              <div className="border-t border-line">
                <div className="flex items-center justify-between px-4 py-2">
                  <span className="text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Accessibility tree · interactive</span>
                  <span className="text-[11.5px] text-muted num">{snap.interactive_elements.length}</span>
                </div>
                {snap.interactive_elements.length === 0 ? (
                  <div className="px-4 pb-3 text-[12px] text-muted">No interactive elements.</div>
                ) : (
                  <table className="w-full text-[12px]">
                    <thead>
                      <tr className="border-y border-line text-left text-[11px] text-muted">
                        <th className="px-4 py-1.5 font-medium">Selector</th>
                        <th className="px-3 py-1.5 font-medium">Role</th>
                        <th className="px-3 py-1.5 font-medium">Name</th>
                      </tr>
                    </thead>
                    <tbody>
                      {snap.interactive_elements.map((e, i) => (
                        <tr key={i} className="border-b border-line last:border-b-0">
                          <td className="mono px-4 py-2 text-fg-2">{e.selector}</td>
                          <td className="px-3 py-2 text-muted">{e.role}</td>
                          <td className="max-w-[220px] truncate px-3 py-2 text-fg-2" title={e.label}>{e.label || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
