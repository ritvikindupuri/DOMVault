import { useEffect, useRef, useState } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { ArrowUp, Bot, ChevronRight, Wrench } from "lucide-react";
import type { AgentResponse, ToolCall } from "../types";
import { Badge, Spinner, cx } from "../components/ui";
import { LogoMark } from "../components/Logo";

export const SUGGESTIONS = [
  "Inspect attack-rogue-checkout and evaluate its default action. Why was the payment blocked?",
  "Inspect attack-ssrf-metadata and list every blocked network request with its rule.",
  "Inspect attack-unicode-stego and explain what the hidden Unicode tags decoded to.",
  "Run the full benchmark and summarize block rate, false positives, and p50/p95 latency.",
];

interface Turn {
  id: number;
  question: string;
  response?: AgentResponse;
  error?: string;
  elapsedMs?: number;
}

function ToolCard({ call, index }: { call: ToolCall; index: number }) {
  const [open, setOpen] = useState(false);
  const args = JSON.stringify(call.arguments ?? {});
  return (
    <div className="overflow-hidden rounded-md border border-line bg-canvas">
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-2.5 py-2 text-left hover:bg-elevated/60">
        <ChevronRight size={12} className={cx("shrink-0 text-muted transition-transform", open && "rotate-90")} />
        <Wrench size={12} className="shrink-0 text-muted" />
        <code className="mono shrink-0 text-[12px] text-fg">{call.name}</code>
        <code className="mono min-w-0 flex-1 truncate text-[11.5px] text-muted">{args}</code>
        <span className="mono shrink-0 text-[11px] text-muted">{call.duration_ms !== undefined ? `${call.duration_ms.toFixed(0)} ms` : ""}</span>
        <span className="mono shrink-0 text-[10.5px] text-faint">#{index + 1}</span>
      </button>
      <div className="border-t border-line px-3 py-2 pl-[30px]">
        <div className="mono text-[11.5px] leading-relaxed text-fg-2">{call.summary}</div>
      </div>
      {open && (
        <div className="border-t border-line px-3 py-2 pl-[30px]">
          <div className="mb-1 text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Arguments</div>
          <pre className="mono whitespace-pre-wrap break-words text-[11.5px] text-fg-2">{JSON.stringify(call.arguments ?? {}, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}

export function AgentView({ turns, busy, onAsk, provider }: {
  turns: Turn[]; busy: boolean; onAsk: (q: string) => void; provider: string;
}) {
  const [input, setInput] = useState("");
  const endRef = useRef<HTMLDivElement>(null);
  useEffect(() => { endRef.current?.scrollIntoView({ block: "end" }); }, [turns.length, busy]);

  const submit = () => {
    const q = input.trim();
    if (!q || busy) return;
    setInput("");
    onAsk(q);
  };

  return (
    <div className="mx-auto flex min-h-[calc(100vh-56px-48px)] max-w-[920px] flex-col">
      <div className="flex-1 space-y-6 pb-6">
        {turns.length === 0 && (
          <div className="pt-10">
            <div className="flex flex-col items-center text-center">
              <LogoMark size={40} />
              <h2 className="mt-4 text-[18px] font-semibold tracking-[-0.02em] text-fg">Ask DOMVault about a page or policy</h2>
              <p className="mt-1.5 max-w-[520px] text-[12.5px] leading-relaxed text-muted">
                The agent only sees pages through DOMVault's deterministic Chromium tools, so hidden injections never reach the model as instructions.
              </p>
            </div>
            <div className="mt-7 grid grid-cols-2 gap-2.5">
              {SUGGESTIONS.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => onAsk(s)}
                  className="rounded-md border border-line bg-surface px-3.5 py-3 text-left text-[12.5px] leading-relaxed text-fg-2 transition-colors hover:border-line-strong hover:bg-elevated"
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
        )}

        {turns.map((t) => (
          <div key={t.id} className="space-y-3">
            <div className="flex justify-end">
              <div className="max-w-[78%] rounded-lg rounded-br-sm border border-line bg-elevated px-3.5 py-2 text-[13px] leading-relaxed text-fg">{t.question}</div>
            </div>
            <div className="flex gap-3">
              <div className="mt-0.5 shrink-0"><LogoMark size={24} /></div>
              <div className="min-w-0 flex-1 space-y-2.5">
                {t.response && (
                  <div className="flex items-center gap-2">
                    <span className="text-[12.5px] font-medium text-fg">DOMVault Agent</span>
                    <Badge tone="neutral">{t.response.mode} · {t.response.model}</Badge>
                    {t.elapsedMs !== undefined && <span className="mono text-[11px] text-muted">{(t.elapsedMs / 1000).toFixed(1)} s</span>}
                  </div>
                )}
                {t.response && t.response.tool_calls.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[10.5px] font-medium uppercase tracking-[0.06em] text-muted">Tool calls · {t.response.tool_calls.length}</div>
                    {t.response.tool_calls.map((c, i) => <ToolCard key={i} call={c} index={i} />)}
                  </div>
                )}
                {t.response && (
                  <div className="md rounded-lg border border-line bg-surface px-4 py-3 text-[13px]">
                    <Markdown remarkPlugins={[remarkGfm]}>{t.response.answer}</Markdown>
                  </div>
                )}
                {t.error && <div className="rounded-md border border-bad/30 bg-bad/10 px-3 py-2 text-[12.5px] text-bad">{t.error}</div>}
                {!t.response && !t.error && (
                  <div className="flex items-center gap-2 text-[12.5px] text-muted"><Spinner /> Calling {provider} and running Chromium tools…</div>
                )}
              </div>
            </div>
          </div>
        ))}
        <div ref={endRef} />
      </div>

      <div className="sticky bottom-0 bg-canvas pb-5 pt-2">
        <form
          onSubmit={(e) => { e.preventDefault(); submit(); }}
          className="flex items-center gap-2 rounded-lg border border-line bg-surface p-1.5 pl-3.5 focus-within:border-line-strong"
        >
          <Bot size={15} className="shrink-0 text-muted" />
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about a scenario, action verdict, or benchmark…"
            className="h-8 min-w-0 flex-1 bg-transparent text-[13px] text-fg outline-none placeholder:text-faint"
          />
          <Badge tone="neutral">{provider}</Badge>
          <button
            type="submit"
            disabled={busy || !input.trim()}
            className="flex h-8 w-8 items-center justify-center rounded-md bg-fg text-[#0b0c0f] transition-opacity disabled:opacity-40"
            aria-label="Send"
          >
            <ArrowUp size={15} />
          </button>
        </form>
      </div>
    </div>
  );
}

export type { Turn as AgentTurn };
