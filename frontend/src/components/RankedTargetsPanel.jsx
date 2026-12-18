import { ChevronDown, Crosshair, FlaskConical } from "lucide-react";

export default function RankedTargetsPanel({ targets, baselineSummary, activeTarget }) {
  if (!baselineSummary && (!targets || targets.length === 0)) {
    return null;
  }

  const base = baselineSummary?.baseline;

  return (
    <details
      open
      className="rounded-2xl bg-white border border-[#E2E1F0] overflow-hidden group"
    >
      <summary className="flex items-center justify-between px-4 py-3 cursor-pointer select-none list-none hover:bg-[#FAF9FE] transition-colors">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-[#F0EFFA] text-[#1E1B3A] shrink-0">
            <Crosshair className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="text-xs font-bold text-[#1E1B3A] flex flex-wrap items-center gap-2">
              <span>Ranked Audit Targets ({targets?.length || 0})</span>
              {baselineSummary?.test_runner && (
                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-[#EEF0FC] text-[#2B2654] border border-indigo-200 font-mono">
                  {baselineSummary.ecosystem} · {baselineSummary.test_runner}
                </span>
              )}
            </div>
          </div>
        </div>
        <ChevronDown
          className="h-4 w-4 text-[#6E6A8A] transition-transform group-open:rotate-180 shrink-0"
          aria-hidden="true"
        />
      </summary>

      <div className="border-t border-[#EFEFF8] p-3.5 space-y-3">
        {base && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[#FAF9FE] border border-[#E2E1F0] px-3 py-2 text-[11px]">
            <span className="inline-flex items-center gap-1.5 font-semibold text-[#1E1B3A]">
              <FlaskConical className="h-3.5 w-3.5 text-indigo-600" aria-hidden="true" />
              Baseline ({baselineSummary?.test_command || "tests"}):
            </span>
            <div className="flex items-center gap-2 font-mono">
              <span className="text-emerald-700 font-semibold">{base.passed} passed</span>
              <span className={base.failed > 0 ? "text-amber-700 font-semibold" : "text-[#5B5777]"}>
                {base.failed} failed
              </span>
              {base.skipped > 0 && <span className="text-[#5B5777]">{base.skipped} skipped</span>}
            </div>
          </div>
        )}

        {targets && targets.length > 0 && (
          <ul className="space-y-2">
            {targets.map((t, idx) => {
              const isCurrent = activeTarget && activeTarget === t.file_path;
              return (
                <li
                  key={t.file_path}
                  className={`rounded-xl border px-3 py-2 text-xs transition-colors ${
                    isCurrent
                      ? "bg-[#EEF0FC] border-indigo-300"
                      : "bg-[#FAF9FE] border-[#E2E1F0]"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-[#1E1B3A] truncate">
                      {idx + 1}. {t.file_path}
                    </span>
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-white border border-[#E2E1F0] text-[#433F62] shrink-0">
                      score {Number(t.score || 0).toFixed(2)}
                    </span>
                  </div>
                  {Array.isArray(t.reasons) && t.reasons.length > 0 && (
                    <p className="text-[11px] text-[#5B5777] mt-1">{t.reasons.join(" · ")}</p>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </details>
  );
}
