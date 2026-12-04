import { useState, useMemo } from "react";
import {
  ChevronLeft,
  ChevronRight,
  AlertTriangle,
  ShieldAlert,
} from "lucide-react";
import SeverityBadge from "../SeverityBadge";

const ROWS_PER_PAGE = 50;

function RecentAlerts({ logs = [], onInvestigate }) {
  const [currentPage, setCurrentPage] = useState(1);

  const alerts = useMemo(() => {
    return logs
      .filter((log) => {
        const severity = (
          log?.detection?.severity || ""
        ).toLowerCase();

        return severity === "high" || severity === "critical";
      })
      .sort((a, b) => {
        const timeA = new Date(
          a?.event?.time || a?.time || 0
        ).getTime();

        const timeB = new Date(
          b?.event?.time || b?.time || 0
        ).getTime();

        return timeB - timeA;
      });
  }, [logs]);

  const totalAlerts = alerts.length;
  const totalPages = Math.max(
    1,
    Math.ceil(totalAlerts / ROWS_PER_PAGE)
  );
  const activePage = Math.min(currentPage, totalPages);

  const startIndex = (activePage - 1) * ROWS_PER_PAGE;
  const endIndex = Math.min(
    startIndex + ROWS_PER_PAGE,
    totalAlerts
  );

  const paginatedAlerts = alerts.slice(startIndex, endIndex);

  const goToPage = (page) => {
    setCurrentPage(Math.max(1, Math.min(page, totalPages)));
  };

  const getPageNumbers = () => {
    const pages = [];
    const maxVisible = 7;

    if (totalPages <= maxVisible) {
      for (let page = 1; page <= totalPages; page++) {
        pages.push(page);
      }
    } else {
      pages.push(1);

      let start = Math.max(2, activePage - 2);
      let end = Math.min(totalPages - 1, activePage + 2);

      if (activePage <= 3) {
        start = 2;
        end = Math.min(5, totalPages - 1);
      }

      if (activePage >= totalPages - 2) {
        start = Math.max(2, totalPages - 4);
        end = totalPages - 1;
      }

      if (start > 2) {
        pages.push("...");
      }

      for (let page = start; page <= end; page++) {
        pages.push(page);
      }

      if (end < totalPages - 1) {
        pages.push("...");
      }

      pages.push(totalPages);
    }

    return pages;
  };

  const formatTimestamp = (log) => {
    const timestamp = log?.event?.time || log?.time;

    if (!timestamp) return "—";

    const date = new Date(timestamp);

    if (Number.isNaN(date.getTime())) return "—";

    return date.toLocaleString("en-GB", {
      hour12: false,
    });
  };

  return (
    <div className="relative w-full overflow-hidden bg-transparent">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-cyan-500/20 to-transparent"
      />

      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-slate-900/80 text-cyan-400 ring-1 ring-inset ring-slate-800/80">
            <ShieldAlert size={17} strokeWidth={1.7} />
          </div>

          <div className="min-w-0">
            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-100">
              Recent Critical Alerts
            </h2>

            <p className="mt-1 text-xs text-slate-500">
              High-priority security events
              <span className="mx-1.5 text-slate-700">/</span>
              <span className="font-mono tabular-nums text-slate-400">
                {totalAlerts.toLocaleString()}
              </span>{" "}
              total
            </p>
          </div>
        </div>

        {totalAlerts > 0 && (
          <div className="flex items-center gap-2 rounded-md bg-slate-900/70 px-2.5 py-1.5 font-mono text-[11px] text-slate-400 ring-1 ring-inset ring-slate-800/70">
            <AlertTriangle
              size={12}
              className="text-cyan-400"
            />

            <span className="tabular-nums">
              Showing {startIndex + 1}–{endIndex} of {totalAlerts}
            </span>
          </div>
        )}
      </div>

      <div className="w-full overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <thead>
            <tr className="border-y border-slate-800/60 bg-slate-950/30 text-[10px] font-bold uppercase tracking-[0.13em] text-slate-500">
              <th className="whitespace-nowrap px-4 py-3 font-semibold">
                Time
              </th>
              <th className="px-4 py-3 font-semibold">
                Host
              </th>
              <th className="px-4 py-3 text-center font-semibold">
                Event
              </th>
              <th className="px-4 py-3 text-center font-semibold">
                Severity
              </th>
              <th className="px-4 py-3 text-right font-semibold">
                Action
              </th>
            </tr>
          </thead>

          <tbody>
            {paginatedAlerts.length === 0 ? (
              <tr className="border-b border-slate-800/40 last:border-b-0">
                <td colSpan={5} className="px-4 py-14 text-center">
                  <div className="mx-auto flex max-w-xs flex-col items-center">
                    <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-slate-900 text-slate-500 ring-1 ring-inset ring-slate-800/70">
                      <ShieldAlert size={18} strokeWidth={1.5} />
                    </div>

                    <p className="text-sm font-medium text-slate-300">
                      No critical alerts
                    </p>

                    <p className="mt-1 text-xs text-slate-600">
                      High and critical severity events will appear here.
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              paginatedAlerts.map((log, index) => (
                <tr
                  key={
                    log?.metadata?.fingerprint ||
                    `${log?.event?.time || log?.time || "alert"}-${log?.event?.event_id ?? "unknown"}-${startIndex + index}`
                  }
                  className="group border-b border-slate-800/40 transition-colors duration-150 last:border-b-0 hover:bg-slate-950/50"
                >
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] tabular-nums text-slate-400">
                    {formatTimestamp(log)}
                  </td>

                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span
                        aria-hidden="true"
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-slate-600 group-hover:bg-cyan-400"
                      />

                      <span className="max-w-[220px] truncate text-xs font-medium text-slate-300 transition-colors duration-150 group-hover:text-white">
                        {log?.event?.host || "Unknown"}
                      </span>
                    </div>
                  </td>

                  <td className="px-4 py-3 text-center">
                    <span className="inline-flex rounded bg-slate-900/70 px-2 py-1 font-mono text-[11px] font-semibold tabular-nums text-cyan-400/90 ring-1 ring-inset ring-slate-800/70 transition-colors duration-150 group-hover:text-cyan-300">
                      {log?.event?.event_id ?? "—"}
                    </span>
                  </td>

                  <td className="px-4 py-3 text-center">
                    <div className="inline-block scale-95">
                      <SeverityBadge
                        severity={log?.detection?.severity}
                      />
                    </div>
                  </td>

                  <td className="px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => onInvestigate?.(log)}
                      className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-400 ring-1 ring-inset ring-slate-800/80 transition-all duration-150 hover:bg-cyan-500/10 hover:text-cyan-300 hover:ring-cyan-500/25 hover:scale-[1.035] active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/50"
                    >
                      Open
                      <ChevronRight
                        size={12}
                        className="transition-transform duration-150 group-hover:translate-x-0.5"
                      />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/50 bg-slate-950/20 px-4 py-3">
          <div className="font-mono text-[10px] font-medium text-slate-600">
            {ROWS_PER_PAGE} rows per page
          </div>

          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => goToPage(activePage - 1)}
              disabled={activePage <= 1}
              className="flex h-7 w-7 items-center justify-center rounded-md text-slate-500 transition-all duration-150 hover:bg-slate-800/80 hover:text-slate-200 hover:scale-105 active:scale-95 disabled:cursor-not-allowed disabled:opacity-25"
              title="Previous page"
              aria-label="Previous page"
            >
              <ChevronLeft size={15} />
            </button>

            {getPageNumbers().map((page, index) =>
              page === "..." ? (
                <span
                  key={`ellipsis-${index}`}
                  className="px-1.5 text-[10px] text-slate-600"
                >
                  ···
                </span>
              ) : (
                <button
                  type="button"
                  key={`page-${page}`}
                  onClick={() => goToPage(page)}
                  aria-label={`Go to page ${page}`}
                  aria-current={
                    activePage === page ? "page" : undefined
                  }
                  className={`relative flex h-7 min-w-[28px] items-center justify-center overflow-hidden rounded-md px-1.5 font-mono text-[11px] font-semibold tabular-nums transition-all duration-150 hover:scale-104 active:scale-96 ${
                    activePage === page
                      ? "bg-cyan-500/10 text-cyan-300 ring-1 ring-inset ring-cyan-500/30"
                      : "text-slate-500 hover:bg-slate-800/60 hover:text-slate-300"
                  }`}
                >
                  {page}
                </button>
              )
            )}

            <button
              type="button"
              onClick={() => goToPage(activePage + 1)}
              disabled={activePage >= totalPages}
              className="flex h-7 w-7 items-center justify-center rounded-md text-slate-500 transition-all duration-150 hover:bg-slate-800/80 hover:text-slate-200 hover:scale-105 active:scale-95 disabled:cursor-not-allowed disabled:opacity-25"
              title="Next page"
              aria-label="Next page"
            >
              <ChevronRight size={15} />
            </button>
          </div>

          <div className="font-mono text-[10px] font-medium tabular-nums text-slate-600">
            Page <span className="text-slate-400">{activePage}</span> of{" "}
            {totalPages}
          </div>
        </div>
      )}
    </div>
  );
}

export default RecentAlerts;