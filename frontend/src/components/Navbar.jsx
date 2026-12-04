import { useState } from "react";
import { User, LogOut, ChevronDown } from "lucide-react";
import { useNavigate } from "react-router-dom";
import api from "../services/api";

import NotificationBell from "./live/NotificationBell";
import EnterpriseSearchBar from "./EnterpriseSearchBar";

function Navbar({ globalSearchQuery, setGlobalSearchQuery }) {
  const navigate = useNavigate();
  const [profileHovered, setProfileHovered] = useState(false);
  const [showLogoutConfirm, setShowLogoutConfirm] = useState(false);
  const [showProfileDropdown, setShowProfileDropdown] = useState(false);

  const logout = () => {
    const token = localStorage.getItem("token");
    if (token) {
      api.post("/logout", {}, { headers: { Authorization: `Bearer ${token}` } })
        .catch((error) => console.error("Server logout failed.", error));
    }
    localStorage.removeItem("token");
    navigate("/login");
  };

  const handleLogoutClick = () => {
    setShowLogoutConfirm(true);
  };

  const handleConfirmLogout = () => {
    setShowLogoutConfirm(false);
    logout();
  };

  const handleCancelLogout = () => {
    setShowLogoutConfirm(false);
  };

  const handleProfileClick = () => {
    setShowProfileDropdown(!showProfileDropdown);
  };

  const handleSearchSubmit = (query) => {
    if (!query?.raw?.trim()) return;

    setGlobalSearchQuery({
      raw: query.raw,
      tokens: query.tokens || {},
      keywords: query.keywords || [],
    });

    navigate(`/search?q=${encodeURIComponent(query.raw)}`);
  };

  return (
    <header className="relative z-40 flex h-16 shrink-0 items-center justify-between border-b border-slate-800/60 bg-slate-950 px-6">
      <div className="flex min-w-0 flex-1 items-center max-w-[600px]">
        <div className="w-full">
          <EnterpriseSearchBar
            value={globalSearchQuery?.raw || ""}
            onChange={(val) => {
              setGlobalSearchQuery({
                raw: val,
                tokens: {},
                keywords: val ? [val] : [],
              });
            }}
            onSearchSubmit={handleSearchSubmit}
          />
        </div>
      </div>

      <div className="relative z-10 ml-5 flex shrink-0 items-center gap-3">
        <div className="relative">
          <NotificationBell />
        </div>

        <div className="relative">
          <button
            onClick={handleProfileClick}
            onMouseEnter={() => setProfileHovered(true)}
            onMouseLeave={() => setProfileHovered(false)}
            className={`flex h-[40px] items-center gap-2 rounded-lg border px-3 transition-all duration-200 ${
              profileHovered
                ? "border-cyan-500/35 bg-slate-900/80"
                : "border-slate-700/80 bg-slate-950/40"
            }`}
            aria-label="Current user: MANI"
          >
            <User
              size={16}
              className="text-cyan-400"
              aria-hidden="true"
            />

            <span className="text-sm font-semibold tracking-wide text-white">
              MANI
            </span>

            <ChevronDown size={14} className="ml-1 text-cyan-400" aria-hidden="true" />
          </button>

          {showProfileDropdown && (
            <div className="absolute top-full right-0 mt-2 w-64 rounded-xl border border-slate-700 bg-slate-900 p-4 shadow-2xl z-50">
              <div className="mb-3 border-b border-slate-700 pb-3">
                <p className="text-sm font-semibold text-white">MANI</p>
                <p className="text-xs text-slate-400">Administrator</p>
              </div>
              <div className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <span className="text-slate-400">Role</span>
                  <span className="text-slate-200">Admin</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Status</span>
                  <span className="text-emerald-400">Online</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Last Login</span>
                  <span className="text-slate-200">Today</span>
                </div>
              </div>
            </div>
          )}
        </div>

        <button
          onClick={handleLogoutClick}
          className="flex h-[40px] items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 text-red-400 transition-all duration-200 hover:border-red-500/50 hover:bg-red-500/20"
          aria-label="Logout"
        >
          <LogOut size={16} aria-hidden="true" />
        </button>
      </div>

      {showLogoutConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
          <div className="w-full max-w-sm rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <p className="mb-5 text-center text-sm font-medium text-slate-200">
              Are you sure you want to logout?
            </p>
            <div className="flex items-center gap-3">
              <button
                onClick={handleCancelLogout}
                className="flex-1 rounded-lg border border-slate-700 bg-slate-800 py-2.5 text-sm font-medium text-slate-300 transition-all duration-200 hover:bg-slate-700"
              >
                No
              </button>
              <button
                onClick={handleConfirmLogout}
                className="flex-1 rounded-lg border border-red-500/40 bg-red-500/15 py-2.5 text-sm font-medium text-red-400 transition-all duration-200 hover:bg-red-500/25"
              >
                Yes
              </button>
            </div>
          </div>
        </div>
      )}
    </header>
  );
}

export default Navbar;