import { Cpu } from "lucide-react";

function formatNumber(n) {
  return Number(n || 0).toLocaleString();
}

export default function TokenMeter({ tokenUsage }) {
  const total = tokenUsage?.total_tokens ?? 0;
  const max = tokenUsage?.max_tokens || 300000;
  const pct = Math.min(100, Math.max(0, Number(tokenUsage?.percent_used ?? 0)));
  const exceeded = Boolean(tokenUsage?.budget_exceeded);

  const barCls = exceeded
    ? "bg-rose-500"
    : pct >= 75
    ? "bg-amber-500"
    : "bg-indigo-600";

  return (
    <div className="rounded-2xl bg-white border border-[#E2E1F0] p-4 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-[#F0EFFA] text-[#1E1B3A]">
            <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <div>
            <div className="text-xs font-bold text-[#1E1B3A]">Session Token Budget</div>
            <div className="text-[11px] text-[#5B5777]">
              {formatNumber(total)} / {formatNumber(max)} tokens
            </div>
          </div>
        </div>
        <span
          className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
            exceeded
              ? "bg-rose-50 text-rose-700 border-rose-200"
              : pct >= 75
              ? "bg-amber-50 text-amber-800 border-amber-200"
              : "bg-[#F4F4F9] text-[#1E1B3A] border-[#E2E1F0]"
          }`}
        >
          {pct.toFixed(1)}%
        </span>
      </div>

      <div
        role="progressbar"
        aria-label="Session token usage"
        aria-valuenow={Math.round(pct)}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-2 w-full rounded-full bg-[#EFEFF8] overflow-hidden"
      >
        <div
          className={`h-full rounded-full transition-all duration-300 ${barCls}`}
          style={{ width: `${pct}%` }}
        />
      </div>

      <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#5B5777]">
        <span>
          Scout: <strong className="text-[#1E1B3A]">{formatNumber(tokenUsage?.scout_tokens)}</strong>
        </span>
        <span>
          Reasoning:{" "}
          <strong className="text-[#1E1B3A]">{formatNumber(tokenUsage?.reasoning_tokens)}</strong>
        </span>
        <span>
          Calls: <strong className="text-[#1E1B3A]">{formatNumber(tokenUsage?.calls_count)}</strong>
        </span>
      </div>
    </div>
  );
}
