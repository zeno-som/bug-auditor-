import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, Search, Terminal } from "lucide-react";

const LEVEL_STYLES = {
  info: "text-indigo-300",
  warn: "text-amber-300",
  success: "text-emerald-300",
  error: "text-rose-300",
};

const FILTER_LEVELS = ["all", "info", "warn", "success", "error"];

export default function LogTerminal({ logs, isRunning }) {
  const scrollRef = useRef(null);
  const [levelFilter, setLevelFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return logs.filter((entry) => {
      const lvl = (entry.level || "info").toLowerCase();
      if (levelFilter !== "all" && lvl !== levelFilter) return false;
      if (!q) return true;
      const hay = `${entry.stage || ""} ${entry.message || ""}`.toLowerCase();
      return hay.includes(q);
    });
  }, [logs, levelFilter, searchQuery]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [filteredLogs.length]);

  return (
    <details
      open={isRunning || logs.length > 0}
      className="rounded-2xl overflow-hidden bg-[#1E1B3A] text-[#EDECF8] shadow-sm border border-[#2F2A56] group"
    >
      <summary className="flex items-center justify-between px-4 py-3.5 cursor-pointer select-none list-none hover:bg-[#252046] transition-colors">
        <div className="flex items-center gap-2.5">
          <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-white/10 text-indigo-200">
            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <span className="text-xs font-semibold tracking-wide">
            Sandbox &amp; Agent Logs
          </span>
          <span className="text-[11px] px-2 py-0.5 rounded-full bg-white/10 text-indigo-200">
            {filteredLogs.length === logs.length
              ? `${logs.length} event${logs.length === 1 ? "" : "s"}`
              : `${filteredLogs.length} / ${logs.length}`}
          </span>
          {isRunning && (
            <span className="inline-flex items-center gap-1.5 text-[11px] text-emerald-300 font-medium">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
              Live
            </span>
          )}
        </div>
        <ChevronDown
          className="h-4 w-4 text-indigo-200 transition-transform group-open:rotate-180"
          aria-hidden="true"
        />
      </summary>

      <div className="border-t border-white/10 bg-[#191632] px-3 py-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter logs by level">
          {FILTER_LEVELS.map((lvl) => {
            const active = levelFilter === lvl;
            return (
              <button
                key={lvl}
                type="button"
                onClick={() => setLevelFilter(lvl)}
                className={`px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wide transition-colors cursor-pointer ${
                  active
                    ? "bg-indigo-500 text-white"
                    : "bg-white/10 text-indigo-200/80 hover:bg-white/15"
                }`}
              >
                {lvl}
              </button>
            );
          })}
        </div>

        <label className="relative flex items-center">
          <Search className="h-3 w-3 text-indigo-300/60 absolute left-2 pointer-events-none" aria-hidden="true" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter logs..."
            aria-label="Filter log messages"
            className="w-36 sm:w-44 rounded-full bg-white/10 border border-white/10 pl-6 pr-2.5 py-0.5 text-[11px] text-white placeholder:text-indigo-200/50 focus:outline-none focus:border-indigo-400"
          />
        </label>
      </div>

      <div className="border-t border-white/10 bg-[#15122B]">
        <pre
          ref={scrollRef}
          role="region"
          aria-label="Live audit terminal log output"
          tabIndex={0}
          className="max-h-64 overflow-y-auto p-4 text-[11px] font-mono leading-relaxed space-y-1 m-0"
        >
          <code>
            {logs.length === 0 ? (
              <span className="text-indigo-300/60">
                Waiting for SSE stream events...
              </span>
            ) : filteredLogs.length === 0 ? (
              <span className="text-indigo-300/60">
                No log events match the active filter.
              </span>
            ) : (
              filteredLogs.map((entry, idx) => {
                const ts = entry.timestamp
                  ? new Date(entry.timestamp * 1000).toLocaleTimeString()
                  : "";
                const lvl = (entry.level || "info").toLowerCase();
                const lvlCls = LEVEL_STYLES[lvl] || LEVEL_STYLES.info;
                return (
                  <div key={idx} className="flex gap-2 py-0.5">
                    <span className="text-indigo-300/50 shrink-0 select-none">[{ts}]</span>
                    <span className={`uppercase w-13 shrink-0 font-semibold ${lvlCls}`}>
                      {lvl}
                    </span>
                    {entry.stage && (
                      <span className="text-violet-300 shrink-0">[{entry.stage}]</span>
                    )}
                    <span className="whitespace-pre-wrap break-words text-slate-100">
                      {entry.message}
                    </span>
                  </div>
                );
              })
            )}
          </code>
        </pre>
      </div>
    </details>
  );
}

