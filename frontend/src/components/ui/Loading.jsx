import { useEffect } from "react";
import { Activity, ShieldCheck } from "lucide-react";
import socraLogo from "../../assets/socra-logo.png";

function Loading({ ready = false, onComplete }) {
  useEffect(() => {
    if (!ready || !onComplete) return undefined;

    const timer = window.setTimeout(onComplete, 550);
    return () => window.clearTimeout(timer);
  }, [ready, onComplete]);

  return (
    <div
      className="fixed inset-0 z-[100] flex min-h-dvh items-center justify-center overflow-hidden bg-black px-6 text-slate-100"
      role="status"
      aria-live="polite"
      aria-label={ready ? "SOCRA AI is ready" : "SOCRA AI is loading"}
    >
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_center,_rgba(8,47,73,0.42)_0%,_rgba(2,6,23,0.58)_38%,_#000_78%)]" />
      <div className="pointer-events-none absolute left-1/2 top-1/2 h-[28rem] w-[28rem] -translate-x-1/2 -translate-y-1/2 rounded-full border border-cyan-400/[0.06]" />
      <div className="pointer-events-none absolute left-1/2 top-1/2 h-[21rem] w-[21rem] -translate-x-1/2 -translate-y-1/2 rounded-full border border-cyan-400/[0.08]" />

      <div className="relative flex w-full max-w-sm flex-col items-center text-center">
        <div className="relative mb-8 flex h-36 w-36 items-center justify-center">
          <div className="absolute inset-0 rounded-full border border-cyan-400/15" />
          <div className="absolute inset-2 rounded-full border border-cyan-400/20 border-t-cyan-300/80 animate-spin [animation-duration:5s]" />
          <div className="absolute inset-5 rounded-full bg-cyan-500/10 blur-2xl" />
          <img
            src={socraLogo}
            alt="SOCRA AI"
            className="relative h-24 w-24 select-none object-contain drop-shadow-[0_0_24px_rgba(34,211,238,0.35)]"
          />
          <span className="absolute right-2 top-5 flex h-7 w-7 items-center justify-center rounded-full border border-emerald-400/30 bg-black text-emerald-300 shadow-[0_0_18px_rgba(52,211,153,0.2)]">
            {ready ? <ShieldCheck size={14} /> : <Activity size={13} className="animate-pulse" />}
          </span>
        </div>

        <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.38em] text-cyan-300/80">
          Security Operations Intelligence
        </p>
        <h1 className="text-3xl font-bold tracking-[0.16em] text-white">SOCRA AI</h1>
        <p className="mt-3 text-sm text-slate-400">
          {ready ? "Your local security workspace is ready." : "Preparing your security workspace…"}
        </p>

        <div className="mt-8 w-56">
          <div className="h-1 overflow-hidden rounded-full bg-slate-800">
            <div
              className={`h-full rounded-full bg-gradient-to-r from-cyan-500 via-sky-400 to-blue-500 transition-all duration-700 ${
                ready ? "w-full" : "w-2/3 animate-pulse"
              }`}
            />
          </div>
          <div className="mt-3 flex items-center justify-center gap-2 text-[10px] font-medium uppercase tracking-[0.2em] text-slate-500">
            <span className={`h-1.5 w-1.5 rounded-full ${ready ? "bg-emerald-400" : "bg-cyan-400 animate-pulse"}`} />
            {ready ? "System ready" : "Initializing local services"}
          </div>
        </div>
      </div>
    </div>
  );
}

export default Loading;
