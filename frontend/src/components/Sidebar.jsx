import {
  LayoutDashboard,
  Bell,
  Clock3,
  FileText,
  Bot,
  Settings,
  Search,
  FolderOpen,
  Crosshair,
  ShieldCheck,
} from "lucide-react";

import { NavLink } from "react-router-dom";
import logo from "../assets/socra-logo.png";

const menu = [
  {
    name: "Dashboard",
    path: "/",
    icon: LayoutDashboard,
  },
  {
    name: "Alerts",
    path: "/alerts",
    icon: Bell,
  },
  {
    name: "Investigation",
    path: "/investigation",
    icon: Search,
  },
  {
    name: "Cases",
    path: "/cases",
    icon: FolderOpen,
  },
  {
    name: "Timeline",
    path: "/timeline",
    icon: Clock3,
  },
  {
    name: "Threat Hunting",
    path: "/threat-hunting",
    icon: Crosshair,
  },
  {
    name: "Threat Intelligence",
    path: "/threat-intel",
    icon: ShieldCheck,
  },
  {
    name: "Reports",
    path: "/reports",
    icon: FileText,
  },
  {
    name: "AI Assistant",
    path: "/chat",
    icon: Bot,
  },
  {
    name: "Settings",
    path: "/settings",
    icon: Settings,
  },
];

function Sidebar() {
  return (
    <div className="relative flex h-full flex-col select-none overflow-hidden p-4 text-slate-200">
      <div className="relative z-10 mb-4 flex shrink-0 items-center gap-4 px-2 py-2">
        <div className="relative flex h-12 w-12 shrink-0 items-center justify-center">
          <img
            src={logo}
            alt="SOCRA AI"
            className="h-12 w-12 object-contain"
          />
        </div>

        <div className="-ml-3 flex min-w-0 flex-col justify-center">
          <h1 className="text-xl font-bold leading-none text-white">
            SOCRA AI
          </h1>
          <p className="mt-1.5 max-w-[150px] break-words text-[10px] font-medium leading-normal text-slate-400">
            Security Investigation
            <br />
            Platform
          </p>
        </div>
      </div>

      <div className="relative mx-2 mb-5 h-px shrink-0 bg-slate-800" />

      <div className="relative z-10 mb-3 flex shrink-0 items-center justify-between px-3">
        <p className="text-xs font-bold uppercase tracking-[0.2em] text-slate-400">
          Main Menu
        </p>
        <span className="h-1.5 w-1.5 rounded-full bg-cyan-400/70" />
      </div>

      <nav
        aria-label="Main navigation"
        className="relative z-10 flex-1 space-y-1 overflow-y-auto px-1 pb-2"
      >
        {menu.map((item) => {
          const Icon = item.icon;

          return (
            <div key={item.name}>
              <NavLink
                to={item.path}
                end={item.path === "/"}
                aria-label={`Navigate to ${item.name} page`}
                className={({ isActive }) =>
                  [
                    "group relative flex items-center gap-3 rounded-lg",
                    "border px-3 py-3 text-sm font-medium",
                    "transition-colors duration-200",
                    "focus:outline-none focus-visible:ring-1",
                    "focus-visible:ring-cyan-500/50",
                    isActive
                      ? "border-slate-800 bg-slate-900/80 text-cyan-400"
                      : "border-transparent text-slate-400 hover:bg-slate-900/50 hover:text-slate-100",
                  ].join(" ")
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && (
                      <span className="absolute inset-0 rounded-lg bg-gradient-to-r from-cyan-500/[0.07] via-cyan-500/[0.025] to-transparent" />
                    )}

                    {isActive && (
                      <span className="absolute bottom-2.5 left-0 top-2.5 w-[3px] rounded-r-md bg-cyan-400" />
                    )}

                    <span className="relative z-10 flex shrink-0 items-center justify-center">
                      <Icon
                        size={16}
                        strokeWidth={isActive ? 2.2 : 1.8}
                        className={
                          isActive
                            ? "text-cyan-400"
                            : "text-slate-500 group-hover:text-slate-300"
                        }
                        aria-hidden="true"
                      />
                    </span>

                    <span className="relative z-10 truncate tracking-wide">
                      {item.name}
                    </span>

                    {isActive && (
                      <span className="relative z-10 ml-auto h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" aria-hidden="true" />
                    )}
                  </>
                )}
              </NavLink>
            </div>
          );
        })}
      </nav>

      <div className="relative z-10 mt-auto shrink-0 border-t border-slate-900 px-1 pt-3">
        <div className="relative flex items-center gap-2 overflow-hidden rounded-md border border-slate-900 bg-slate-900/30 px-2.5 py-2">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
          <span className="text-[9px] font-bold uppercase tracking-wider text-slate-400">
            Console Live
          </span>
          <span className="ml-auto text-[8px] font-medium tracking-wider text-emerald-500/80">
            ACTIVE
          </span>
        </div>
      </div>
    </div>
  );
}

export default Sidebar;