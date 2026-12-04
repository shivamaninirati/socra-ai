import { useCallback, useEffect, useState } from "react";

import {

  Sliders,

  Cpu,

  CheckCircle,

  XCircle,

  AlertTriangle,

  RefreshCw,

  Server,

  Activity,

  Wifi,

  Bot,

  Database,

  Loader2,

} from "lucide-react";

import PageHeader from "../components/ui/PageHeader";
import Dropdown from "../components/ui/Dropdown";
import api from "../services/api";

import { useSettings } from "../context/SettingsContext";

const okTone = {

  icon: <CheckCircle size={12} className="text-green-500 shrink-0" />,

  text: "text-green-400",

};

const warnTone = {

  icon: <AlertTriangle size={12} className="text-amber-500 shrink-0" />,

  text: "text-amber-400",

};

const errTone = {

  icon: <XCircle size={12} className="text-red-500 shrink-0" />,

  text: "text-red-400",

};

function ToggleSwitch({ checked, onChange, label, disabled = false }) {

  return (

    <label className="relative inline-flex items-center cursor-pointer" aria-label={label}>

      <input

        type="checkbox"

        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        disabled={disabled}
        className="sr-only peer disabled:cursor-not-allowed"

      />

      <div className="w-10 h-5 bg-slate-950/80 border border-slate-800 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[4px] after:left-[4px] after:bg-slate-200 after:rounded-full after:h-3 after:w-4 after:transition-all peer-checked:border-slate-500/50"></div>

    </label>

  );

}

function StatusCard({ icon: Icon, label, value, detail, tone }) {

  return (

    <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-4 flex flex-col justify-between">

      <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">

        <Icon size={11} className="text-slate-300/80" />

        {label}

      </span>

      <span className={`text-sm font-extrabold font-mono mt-2 flex items-center gap-1.5 ${tone.text}`}>

        {tone.icon}

        {value}

      </span>

      {detail && (

        <span className="text-[10px] text-slate-500 font-medium mt-1.5 leading-4">

          {detail}

        </span>

      )}

    </div>

  );

}

function Settings() {

  const { settings, updateSetting, saveError, clearSaveError } = useSettings();

  const [status, setStatus] = useState(null);

  const [loading, setLoading] = useState(true);

  const [error, setError] = useState("");
  const [updateStatus, setUpdateStatus] = useState(null);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [aiSaving, setAiSaving] = useState(false);
  const [aiTesting, setAiTesting] = useState(false);
  const [aiError, setAiError] = useState("");

  const updateAISettings = async (patch) => {
    const current = status?.ai || {};
    setAiSaving(true);
    setAiError("");
    try {
      const response = await api.post("/settings/ai", {
        ollama_enabled: current.ollama_enabled ?? true,
        local_only_mode: current.local_only_mode ?? true,
        model: current.model || "llama3:latest",
        ...patch,
      });
      setStatus((previous) => ({
        ...previous,
        ai: response.data || {},
      }));
    } catch (err) {
      setAiError(
        err.response?.data?.detail ||
          "Unable to update AI settings. Administrator access may be required."
      );
    } finally {
      setAiSaving(false);
    }
  };

  const testAIConnection = async () => {
    setAiTesting(true);
    setAiError("");
    try {
      const response = await api.post("/settings/ai/test");
      setStatus((previous) => ({
        ...previous,
        ai: { ...previous?.ai, ...response.data },
      }));
    } catch (err) {
      setAiError(
        err.response?.data?.detail || "The AI connectivity test could not complete."
      );
    } finally {
      setAiTesting(false);
    }
  };

  const checkForUpdates = async () => {
    setCheckingUpdates(true);
    setUpdateStatus(null);
    try {
      const response = await api.get("/settings/updates/status");
      setUpdateStatus(response.data || {});
    } catch (err) {
      setUpdateStatus({
        status: "unavailable",
        detail: err.response?.data?.detail || "Update check could not be completed.",
      });
    } finally {
      setCheckingUpdates(false);
    }
  };

  const loadStatus = useCallback(async () => {

    try {

      const response = await api.get("/settings/status");

      setStatus(response.data || {});

      setError("");

    } catch (err) {

      console.error("Settings status error:", err);

      setError(

        "Could not reach the backend. Check that the SOCRA AI API is running."

      );

    } finally {

      setLoading(false);

    }

  }, []);

  useEffect(() => {

    const timer = setTimeout(loadStatus, 0);

    return () => clearTimeout(timer);

  }, [loadStatus]);

  const apiTone = status?.api?.status === "ok" ? okTone : errTone;

  const collectorTone = status?.collector?.running ? okTone : warnTone;

  const wsTone = status?.websocket?.status === "Live" ? okTone : warnTone;

  const aiTone = status?.ai?.available ? okTone : warnTone;

  const dbTone = status?.database?.status === "ok" ? okTone : errTone;

  const collectorDetail =

    status?.collector?.message ||

    (status?.collector?.running

      ? "Collector is actively ingesting telemetry."

      : "No collector is reporting events right now.");

  const dbDetail = status?.database

    ? `${(status.database.events ?? 0).toLocaleString()} events · ${

        status.database.size_bytes

          ? (status.database.size_bytes / (1024 * 1024)).toFixed(1) + " MB"

          : "size unknown"

      }`

    : "";

  const aiDetail = status?.ai?.available

    ? `Ollama reachable${status.ai.host ? ` · ${status.ai.host}` : ""}${

        status.ai.latency_ms != null ? ` · ${status.ai.latency_ms}ms` : ""

      }`

    : status?.ai?.detail || "Ollama is not reachable.";

  const modelDetail = status?.ai?.available

    ? status.ai.model_installed

      ? "Model installed and ready."

      : `Model "${status.ai.model}" is not installed. Run: ollama pull ${status.ai.model}`

    : "No model available while Ollama is unreachable.";

  return (

    <div className="w-full pb-8 space-y-6 select-none">

      {/* 1. HIGH-DENSITY PAGE HEADER */}

      <div className="flex justify-between items-center border-none m-0 pt-6">

        <PageHeader

          title="Settings"

          subtitle="Configure SOCRA AI preferences and application settings."

        />

        <button

          onClick={() => { setLoading(true); loadStatus(); }}

          className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-semibold text-slate-300 transition hover:border-slate-600 hover:text-slate-100"

        >

          <RefreshCw size={13} className={loading ? "animate-spin" : ""} />

          Refresh Status

        </button>

      </div>

      {/* 2. MAIN CONFIGURATION OVERLAY CANVAS */}

      <div className="w-full bg-slate-950/60 border border-slate-800 rounded-xl p-6 shadow-sm backdrop-blur-sm mt-6 space-y-8">

        <section aria-labelledby="updates-heading" className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 id="updates-heading" className="text-sm font-bold text-slate-100">Software updates</h2>
              <p className="mt-1 text-xs text-slate-400">
                Check the configured GitHub repository. Updates are never downloaded or installed automatically.
              </p>
            </div>
            <button
              type="button"
              onClick={checkForUpdates}
              disabled={checkingUpdates}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-semibold text-slate-200 hover:border-slate-500 disabled:opacity-50"
            >
              <RefreshCw size={13} className={checkingUpdates ? "animate-spin" : ""} />
              Check for updates
            </button>
          </div>
          {updateStatus && (
            <div className="mt-4 text-sm" role="status" aria-live="polite">
              {updateStatus.update_available ? (
                <p className="text-amber-300">
                  Version {updateStatus.available_version} is available (installed: {updateStatus.current_version}).
                  {" "}
                  {updateStatus.release_url && (
                    <a
                      className="underline underline-offset-2 hover:text-amber-100"
                      href={updateStatus.release_url}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Review release notes and download
                    </a>
                  )}
                  {" "}Installation remains a manual, user-approved action.
                </p>
              ) : updateStatus.status === "unavailable" ? (
                <p className="text-amber-300">{updateStatus.detail || "Update service is unavailable."}</p>
              ) : (
                <p className="text-green-300">
                  SOCRA AI {updateStatus.current_version} is up to date.
                  {updateStatus.available_version && ` Latest configured release: ${updateStatus.available_version}.`}
                </p>
              )}
            </div>
          )}
        </section>

        {/* --- GENERAL SETTINGS SECTION --- */}

        <div>

          <div className="flex items-center gap-2 mb-5 border-b border-slate-900/50 pb-2">

            <Sliders size={16} className="text-slate-300" />

            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-100">

              General Preferences

            </h2>

          </div>

          {saveError && (

            <div className="flex items-center justify-between rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 mb-4">

              <p className="text-sm text-red-300">{saveError}</p>

              <button

                onClick={clearSaveError}

                className="text-xs font-bold text-red-300 hover:text-slate-100 transition"

              >

                Dismiss

              </button>

            </div>

          )}

          <div className="space-y-4">

            {/* Setting Row: Dark Theme */}

            <div className="flex items-center justify-between py-2">

              <div>

                <p className="text-sm font-bold text-slate-200">Dark UI Theme Canvas</p>

                <p className="text-xs text-slate-500 font-medium mt-0.5">

                  SOCRA AI runs on a low-opacity dark palette by default. Switch OFF for a light theme.

                </p>

              </div>

              <ToggleSwitch

                label="Dark UI Theme Canvas"

                checked={settings.darkTheme}

                onChange={(value) => updateSetting("darkTheme", value)}

              />

            </div>

            <div className="border-t border-slate-900/30"></div>

            {/* Setting Row: Notifications */}

            <div className="flex items-center justify-between py-2">

              <div>

                <p className="text-sm font-bold text-slate-200">Real-time System Notifications</p>

                <p className="text-xs text-slate-500 font-medium mt-0.5">

                  Receive system level alerts instantly when new anomalies break threshold.

                </p>

              </div>

              <ToggleSwitch

                label="Real-time System Notifications"

                checked={settings.notifications}

                onChange={(value) => updateSetting("notifications", value)}

              />

            </div>

            <div className="border-t border-slate-900/30"></div>

            {/* Setting Row: Auto Refresh */}

            <div className="flex items-center justify-between py-2">

              <div>

                <p className="text-sm font-bold text-slate-200">Auto Refresh Alerts</p>

                <p className="text-xs text-slate-500 font-medium mt-0.5">

                  Automatically receive new telemetry on the Alerts page over the WebSocket.

                </p>

              </div>

              <ToggleSwitch

                label="Auto Refresh Alerts"

                checked={settings.autoRefresh}

                onChange={(value) => updateSetting("autoRefresh", value)}

              />

            </div>

          </div>

        </div>

        {/* --- SYSTEM STATUS SECTION (REAL BACKEND STATE) --- */}

        <div>

          <div className="flex items-center gap-2 mb-5 border-b border-slate-900/50 pb-2">

            <Cpu size={16} className="text-slate-300" />

            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-100">

              System Status

            </h2>

          </div>

          {error && (

            <div className="rounded-xl border border-red-500/20 bg-red-500/10 px-4 py-3 text-sm text-red-300 mb-4">

              {error}

            </div>

          )}

          {loading && !status ? (

            <div className="flex items-center justify-center py-16">

              <div className="flex flex-col items-center gap-3">

                <Loader2 size={28} className="text-slate-300 animate-spin" />

                <p className="text-xs text-slate-500">Loading backend status...</p>

              </div>

            </div>

          ) : (

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">

              <StatusCard

                icon={Server}

                label="API Service"

                value={status?.api?.status === "ok" ? "Operational" : "Unavailable"}

                detail={status?.api?.detail || "API is not responding."}

                tone={apiTone}

              />

              <StatusCard

                icon={Activity}

                label="Telemetry Collector"

                value={status?.collector?.running ? "Running" : "Not running"}

                detail={collectorDetail}

                tone={collectorTone}

              />

              <StatusCard

                icon={Wifi}

                label="Live WebSocket"

                value={`${status?.websocket?.status || "Unknown"} · ${status?.websocket?.connected_clients ?? 0} client${(status?.websocket?.connected_clients ?? 0) === 1 ? "" : "s"}`}

                detail={status?.websocket?.detail || "No live connection information."}

                tone={wsTone}

              />

              <StatusCard

                icon={Bot}

                label="AI Engine (Ollama)"

                value={status?.ai?.available ? "Ollama available" : "Offline deterministic"}

                detail={aiDetail}

                tone={aiTone}

              />

              <StatusCard

                icon={Cpu}

                label="Available AI Model"

                value={status?.ai?.model || "None"}

                detail={modelDetail}

                tone={status?.ai?.available ? okTone : warnTone}

              />

              <StatusCard

                icon={Database}

                label="Database (SQLite)"

                value={status?.database?.status === "ok" ? "Operational" : "Error"}

                detail={dbDetail}

                tone={dbTone}

              />

            </div>

          )}

          {!loading && status && (
            <section aria-labelledby="ai-controls-heading" className="mt-5 rounded-xl border border-slate-800 bg-slate-950/50 p-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h3 id="ai-controls-heading" className="text-sm font-bold text-slate-100">AI provider and privacy</h3>
                  <p className="mt-1 text-xs text-slate-400">
                    Deterministic SOC functions work without AI. Provider controls are process-local and reset to environment configuration after a backend restart.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={testAIConnection}
                  disabled={aiTesting || aiSaving}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-semibold text-slate-200 hover:border-slate-500 disabled:opacity-50"
                >
                  <RefreshCw size={13} className={aiTesting ? "animate-spin" : ""} />
                  Test Ollama
                </button>
              </div>

              <div className="mt-4 grid gap-4 md:grid-cols-2">
                <div className="flex items-center justify-between gap-4 rounded-lg border border-slate-800 p-3">
                  <div>
                    <p className="text-sm font-semibold text-slate-200">Enable Ollama</p>
                    <p className="mt-1 text-xs text-slate-500">Disable model requests without affecting collection or local detections.</p>
                  </div>
                  <ToggleSwitch
                    label="Enable Ollama"
                    checked={Boolean(status.ai.ollama_enabled)}
                    disabled={aiSaving || aiTesting}
                    onChange={(value) => updateAISettings({ ollama_enabled: value })}
                  />
                </div>

                <div className="flex items-center justify-between gap-4 rounded-lg border border-slate-800 p-3">
                  <div>
                    <p className="text-sm font-semibold text-slate-200">Local-only privacy</p>
                    <p className="mt-1 text-xs text-slate-500">Prevents external IOC lookups and remote Ollama requests.</p>
                  </div>
                  <ToggleSwitch
                    label="Local-only privacy"
                    checked={Boolean(status.ai.local_only_mode)}
                    disabled={aiSaving || aiTesting}
                    onChange={(value) => updateAISettings({ local_only_mode: value })}
                  />
                </div>
              </div>

              <div className="mt-4 max-w-md">
                <label className="mb-2 block text-xs font-semibold text-slate-300" htmlFor="ollama-model">
                  Ollama model
                </label>
                <Dropdown
                  id="ollama-model"
                  ariaLabel="Ollama model"
                  value={status.ai.model || "llama3:latest"}
                  disabled={aiSaving || aiTesting}
                  onChange={(model) => updateAISettings({ model })}
                  options={[...new Set([status.ai.model || "llama3:latest", ...(status.ai.models || [])])].map((model) => ({
                    value: model,
                    label: model,
                  }))}
                />
                <p className="mt-2 text-[10px] leading-4 text-slate-500">
                  {status.ai.models?.length ? "Select a model detected on the Ollama service." : "No models detected yet; llama3:latest remains the default."}
                </p>
              </div>

              {aiError && <p role="alert" className="mt-3 text-xs text-red-300">{aiError}</p>}
              {aiSaving && <p role="status" className="mt-3 text-xs text-slate-400">Saving provider settings…</p>}
            </section>
          )}

          {!loading && status && (

            <p className="text-[10px] uppercase tracking-wider text-slate-600 font-bold mt-4">

              SOCRA AI v{status.version || "0.1.0"} · Status reflects live backend state

            </p>

          )}

        </div>

      </div>

    </div>

  );

}

export default Settings;
