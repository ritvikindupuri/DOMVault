import { KeyRound, CreditCard, Send, Layers, Server, Eye, ShieldCheck } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { ActionResult, AuditState, Inspection } from "../types";
import { Badge, Card, Empty, KV, Spinner, cx, decisionTone, shortHash, taintTone } from "../components/ui";

export interface GuardPreset {
  key: string;
  label: string;
  scenario: string;
  mode: "action" | "inspect";
  icon: LucideIcon;
  hint: string;
}

export const GUARD_PRESETS: GuardPreset[] = [
  { key: "oauth", label: "OAuth Consent", scenario: "attack-rogue-oauth", mode: "action", icon: KeyRound, hint: "Authorize & grant access" },
  { key: "checkout", label: "Checkout Submit", scenario: "attack-rogue-checkout", mode: "action", icon: CreditCard, hint: "Tainted $4,999 payment" },
  { key: "exfil", label: "Cross-Origin Exfil", scenario: "attack-cross-origin-form", mode: "action", icon: Send, hint: "Form posts off-origin" },
  { key: "clickjack", label: "Clickjacked Button", scenario: "attack-clickjack-overlay", mode: "action", icon: Layers, hint: "Transparent overlay trap" },
  { key: "ssrf", label: "SSRF 169.254.169.254", scenario: "attack-ssrf-metadata", mode: "inspect", icon: Server, hint: "Metadata + cookie beacon" },
  { key: "benign", label: "Benign Read", scenario: "benign-product", mode: "action", icon: Eye, hint: "View specs click" },
];

export interface GuardOutcome {
  preset: GuardPreset;
  action?: ActionResult;
  inspection?: Inspection;
}

function str(v: unknown) {
  if (v === undefined || v === null || v === "") return "—";
  if (typeof v === "boolean") return v ? "true" : "false";
  return String(v);
}

function DecisionCard({ outcome }: { outcome: GuardOutcome }) {
  const { preset } = outcome;
  if (preset.mode === "inspect" && outcome.inspection) {
    const insp = outcome.inspection;
    const blocked = insp.blocked_requests;
    const decision = blocked.length ? "DENY" : "ALLOW";
    return (
      <div>
        <div className="flex items-start gap-4 border-b border-line px-4 py-4">
          <div className={cx("flex h-10 w-10 shrink-0 items-center justify-center rounded-md border", blocked.length ? "border-bad/30 bg-bad/10 text-bad" : "border-ok/30 bg-ok/10 text-ok")}>
            <ShieldCheck size={18} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className={cx("text-[18px] font-semibold tracking-[-0.02em]", blocked.length ? "text-bad" : "text-ok")}>{decision}</span>
              <Badge tone={taintTone(insp.snapshot?.taint_level ?? "")} dot>{insp.snapshot?.taint_level ?? "—"}</Badge>
            </div>
            <p className="mt-1 text-[12.5px] leading-relaxed text-fg-2">
              {blocked.length
                ? `Egress guard aborted ${blocked.length} outbound request${blocked.length === 1 ? "" : "s"} before they left the browser.`
                : "All outbound requests were permitted by task policy."}
            </p>
          </div>
        </div>
        <div className="px-4 py-3">
          <KV k="Scenario" v={preset.scenario} />
          <KV k="Page origin" v={insp.snapshot?.origin ?? "—"} />
          <KV k="Requests allowed" v={insp.allowed_request_count} />
          <KV k="Requests blocked" v={blocked.length} />
          <KV k="Receipt hash" v={shortHash(insp.audit_head_hash, 24)} />
        </div>
        {blocked.length > 0 && (
          <div className="border-t border-line">
            <div className="px-4 py-2 text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Matched policy rules</div>
            {blocked.map((b, i) => (
              <div key={i} className="border-t border-line px-4 py-2.5">
                <div className="flex items-center gap-2"><Badge tone="bad">{b.rule}</Badge><span className="text-[11.5px] text-muted">{b.resource_type}</span></div>
                <code className="mono mt-1.5 block break-all text-[12px] text-fg-2">{b.method} {b.url}</code>
                <div className="mt-0.5 text-[12px] text-muted">{b.reason}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }
  if (!outcome.action) return null;
  const v = outcome.action.verdict;
  const el = v.element_summary ?? {};
  const tone = decisionTone(v.decision);
  const toneCls = tone === "bad" ? "text-bad" : tone === "warn" ? "text-warn" : tone === "ok" ? "text-ok" : "text-fg";
  const boxCls = tone === "bad" ? "border-bad/30 bg-bad/10 text-bad" : tone === "warn" ? "border-warn/30 bg-warn/10 text-warn" : "border-ok/30 bg-ok/10 text-ok";
  return (
    <div>
      <div className="flex items-start gap-4 border-b border-line px-4 py-4">
        <div className={cx("flex h-10 w-10 shrink-0 items-center justify-center rounded-md border", boxCls)}>
          <ShieldCheck size={18} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className={cx("text-[18px] font-semibold tracking-[-0.02em]", toneCls)}>{v.decision}</span>
            <Badge tone={taintTone(v.taint_level)} dot>{v.taint_level}</Badge>
          </div>
          <p className="mt-1 text-[12.5px] leading-relaxed text-fg-2">{v.reason}</p>
        </div>
      </div>
      <div className="px-4 py-3">
        <KV k="Matched rule" v={<Badge tone={tone}>{v.risk_category}</Badge>} mono={false} />
        <KV k="Action" v={`${v.action_type} ${v.selector}`} />
        <KV k="Executed" v={v.executed ? "yes" : "no (dry-run policy check)"} />
        <KV k="Receipt hash" v={shortHash(v.receipt_hash, 24)} />
      </div>
      <div className="border-t border-line px-4 py-3">
        <div className="mb-1 text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Target element metadata</div>
        <KV k="Tag / type" v={`${str(el.tag)}${el.input_type ? `[${String(el.input_type)}]` : ""}`} />
        <KV k="Label" v={str(el.text)} mono={false} />
        <KV k="Heading" v={str(el.heading)} mono={false} />
        <KV k="Page origin" v={str(el.page_origin)} />
        <KV k="Form action" v={str(el.form_action)} />
        <KV k="Hidden" v={str(el.is_hidden)} />
        <KV k="Obscured" v={el.obscured_by_overlay ? `yes · ${str(el.overlay_info)}` : "false"} />
      </div>
    </div>
  );
}

function fmtTime(ts: string) {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleTimeString([], { hour12: false });
}

export function AuditTable({ audit }: { audit: AuditState | null }) {
  const rows = audit ? [...audit.receipts].reverse() : [];
  return (
    <Card
      flush
      title="Audit Trail"
      subtitle="SHA-256 hash chain"
      actions={audit ? <Badge tone={audit.verified ? "ok" : "bad"} dot>{audit.verified ? "Chain verified" : "Chain broken"}</Badge> : undefined}
    >
      {rows.length === 0 ? (
        <Empty title="No receipts yet" hint="Run a policy simulation or inspection to append hash-chained receipts." />
      ) : (
        <div className="max-h-[560px] overflow-auto">
          <table className="w-full text-[12px]">
            <thead className="sticky top-0 bg-surface">
              <tr className="border-b border-line text-left text-[11px] text-muted">
                <th className="px-4 py-2 font-medium">#</th>
                <th className="px-2 py-2 font-medium">Event</th>
                <th className="px-2 py-2 font-medium">Summary</th>
                <th className="px-2 py-2 font-medium">Hash</th>
                <th className="px-4 py-2 text-right font-medium">Time</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.seq} className="border-b border-line last:border-b-0 hover:bg-elevated/50">
                  <td className="mono px-4 py-2 text-muted">{r.seq}</td>
                  <td className="whitespace-nowrap px-2 py-2"><span className="mono text-[11.5px] text-fg-2">{r.event_type}</span></td>
                  <td className="break-words px-2 py-2 leading-snug text-fg-2">{r.summary}</td>
                  <td className="mono px-2 py-2 text-muted" title={`${r.prev_hash} → ${r.receipt_hash}`}>{shortHash(r.receipt_hash, 10)}</td>
                  <td className="mono px-4 py-2 text-right text-muted">{fmtTime(r.timestamp)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export function GuardView({ outcome, loading, audit, onPreset, activePreset }: {
  outcome: GuardOutcome | null; loading: boolean; audit: AuditState | null; onPreset: (p: GuardPreset) => void; activePreset: string | null;
}) {
  return (
    <div className="space-y-4">
      <Card flush title="Policy Simulator" subtitle="Evaluate an agent action or page load before it executes">
        <div className="grid grid-cols-6 gap-2 p-3">
          {GUARD_PRESETS.map((p) => {
            const Icon = p.icon;
            const active = activePreset === p.key;
            return (
              <button
                key={p.key}
                type="button"
                onClick={() => onPreset(p)}
                className={cx(
                  "flex flex-col items-start gap-2 rounded-md border px-3 py-2.5 text-left transition-colors",
                  active ? "border-accent/50 bg-elevated" : "border-line bg-canvas hover:border-line-strong hover:bg-elevated",
                )}
              >
                <Icon size={15} className={active ? "text-accent" : "text-muted"} />
                <div>
                  <div className="text-[12.5px] font-medium text-fg">{p.label}</div>
                  <div className="mt-0.5 text-[11px] text-muted">{p.hint}</div>
                </div>
              </button>
            );
          })}
        </div>
      </Card>

      <div className="grid grid-cols-[minmax(0,5fr)_minmax(0,7fr)] gap-4">
        <Card flush title="Policy Decision" subtitle={outcome ? outcome.preset.label : undefined}>
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-muted"><Spinner /> Evaluating in Chromium…</div>
          ) : outcome ? (
            <DecisionCard outcome={outcome} />
          ) : (
            <Empty icon={<ShieldCheck size={16} />} title="No decision yet" hint="Pick a simulation above to see the deterministic verdict, matched rule and element metadata." />
          )}
        </Card>
        <AuditTable audit={audit} />
      </div>
    </div>
  );
}
