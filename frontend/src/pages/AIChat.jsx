import { useState, useEffect, useRef, useCallback } from "react";

import {

  Bot, Shield, Search, Terminal, FileWarning, Brain, Send,

  Plus, MessageSquare, Trash2, Pencil, X, StopCircle,

  RotateCcw, Loader2, MessageCircle, MoreVertical,

} from "lucide-react";

import api from "../services/api";
import PageHeader from "../components/ui/PageHeader";
import Dropdown from "../components/ui/Dropdown";

const monotonicNow = () => performance.now();

/* ── Component ────────────────────────────────────────────────────── */

function StructuredMessage({ content }) {
  const lines = String(content || "").split("\n");
  const elements = [];
  let bulletItems = [];

  const flushBullets = (key) => {
    if (!bulletItems.length) return;
    elements.push(
      <ul key={key} className="my-2 list-disc space-y-1 pl-5 marker:text-cyan-400">
        {bulletItems.map((item, index) => <li key={`${key}-${index}`}>{item}</li>)}
      </ul>
    );
    bulletItems = [];
  };

  lines.forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed) {
      flushBullets(`bullets-${index}`);
      elements.push(<div key={`gap-${index}`} className="h-2" />);
      return;
    }
    if (trimmed.startsWith("## ")) {
      flushBullets(`bullets-${index}`);
      elements.push(
        <h3 key={`heading-${index}`} className="mt-3 text-xs font-bold uppercase tracking-wider text-cyan-300 first:mt-0">
          {trimmed.slice(3)}
        </h3>
      );
      return;
    }
    if (trimmed.startsWith("- ") || trimmed.startsWith("• ")) {
      bulletItems.push(trimmed.replace(/^[-•]\s*/, ""));
      return;
    }
    flushBullets(`bullets-${index}`);
    elements.push(<p key={`text-${index}`} className="text-[13px] leading-6 text-slate-200">{trimmed}</p>);
  });
  flushBullets("bullets-end");

  return <div className="space-y-0.5">{elements}</div>;
}

function AIChat() {

  const [question, setQuestion] = useState("");

  const [messages, setMessages] = useState([]);

  const [chatMode, setChatMode] = useState(() =>
    localStorage.getItem("socra_ai_chat_mode") === "ollama" ? "ollama" : "socra_local"
  );

  const [currentConversationId, setCurrentConversationId] = useState(null);

  const [conversations, setConversations] = useState([]);

  const [loadingHistory, setLoadingHistory] = useState(true);

  const [loadError, setLoadError] = useState(null);

  const [aiStatus, setAiStatus] = useState({ checking: true, available: false });

  const [searchQuery, setSearchQuery] = useState("");

  const [searchResults, setSearchResults] = useState(null);

  const [activeMenuId, setActiveMenuId] = useState(null);

  const [renamingId, setRenamingId] = useState(null);

  const [renameValue, setRenameValue] = useState("");

  const [deleteConfirm, setDeleteConfirm] = useState(null);

  const [deleteAllConfirm, setDeleteAllConfirm] = useState(false);

  const [abortController, setAbortController] = useState(null);

  // FIFO message queue for non-blocking chat processing.

  // The refs are the source of truth for the worker (so it can be driven

  // synchronously, independent of render timing); the state mirrors them for

  // rendering (queued-count badge, status chips, generating indicator).

  const [messageQueue, setMessageQueue] = useState([]);

  const [isProcessing, setIsProcessing] = useState(false);

  const [activeElapsedMs, setActiveElapsedMs] = useState(0);

  const messageQueueRef = useRef([]);

  const processingRef = useRef(false);

  const currentConversationIdRef = useRef(null);

  const conversationCreationRef = useRef(null);

  const messagesEndRef = useRef(null);

  const textareaRef = useRef(null);

  const sidebarRef = useRef(null);

  const STORAGE_KEY = "socra_ai_selected_conversation";

  /* ── Scroll to bottom ─────────────────────────────────────────── */

  const scrollToBottom = useCallback(() => {

    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });

  }, []);

  useEffect(() => { scrollToBottom(); }, [messages, scrollToBottom]);

  useEffect(() => {
    let active = true;
    api.get("/ai/health")
      .then(({ data }) => {
        if (active) {
          setAiStatus({
            checking: false,
            available: Boolean(data?.available && data?.model_installed),
            provider: data?.provider || "AI provider",
            model: data?.model || "",
            mode: data?.mode || "offline_deterministic",
          });
        }
      })
      .catch(() => {
        if (active) setAiStatus({ checking: false, available: false });
      });

    return () => {
      active = false;
    };
  }, []);

  /* ── Load messages for a specific conversation ──────────────── */

  const loadConversationMessages = async (conversationId) => {

    try {

      const resp = await api.get(`/ai/conversations/${conversationId}`);

      if (resp.data?.success) {

        setMessages(resp.data.messages || []);

        setCurrentConversationId(conversationId);
        currentConversationIdRef.current = conversationId;

        localStorage.setItem(STORAGE_KEY, conversationId);

        setLoadError(null);

      } else {

        setLoadError("Unable to load conversation.");

      }

    } catch (error) {

      console.error("Failed to load conversation:", error);

      setLoadError("Unable to load conversation.");

    }

  };

  /* ── Initialize: load list + restore selected conversation ───── */

  const initializeChat = useCallback(async () => {
    try {

      const resp = await api.get("/ai/conversations");

      if (!resp.data?.success) {

        setLoadError("Unable to load conversation history.");

        setLoadingHistory(false);

        return;

      }

      const convs = resp.data.conversations || [];

      setConversations(convs);

      const savedId = localStorage.getItem(STORAGE_KEY);

      const targetId = savedId && convs.find((c) => c.id === savedId)

        ? savedId

        : convs.length > 0 ? convs[0].id : null;

      if (targetId) {

        await loadConversationMessages(targetId);

      } else {

        setCurrentConversationId(null);
        currentConversationIdRef.current = null;

        setMessages([]);

      }

    } catch (error) {

      console.error("Failed to initialize chat:", error);

      setLoadError("Unable to load conversation history.");

    } finally {
      setLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void initializeChat();
    }, 0);
    return () => clearTimeout(timer);
  }, [initializeChat]);

  /* ── Refresh conversation list WITHOUT changing selected conv ── */

  const refreshConversationList = async () => {

    try {

      const resp = await api.get("/ai/conversations");

      if (resp.data?.success) {

        setConversations(resp.data.conversations || []);

      }

    } catch (error) {

      console.error("Failed to refresh conversations:", error);

    }

  };

  /* ── Click a conversation from the list ─────────────────────── */

  const selectConversation = async (conversationId) => {

    if (conversationId === currentConversationId) return;

    setActiveMenuId(null);

    await loadConversationMessages(conversationId);

  };

  const ensureConversation = async () => {
    if (currentConversationIdRef.current) return currentConversationIdRef.current;

    if (!conversationCreationRef.current) {
      conversationCreationRef.current = api
        .post("/ai/conversations/new", { title: "New Conversation" })
        .then((resp) => {
          if (!resp.data?.success || !resp.data?.conversation?.id) {
            throw new Error(resp.data?.error || "Could not create a saved chat.");
          }

          const newConv = {
            ...resp.data.conversation,
            message_count: 0,
            last_message_content: "",
          };
          currentConversationIdRef.current = newConv.id;
          setCurrentConversationId(newConv.id);
          setConversations((prev) => [newConv, ...prev.filter((item) => item.id !== newConv.id)]);
          localStorage.setItem(STORAGE_KEY, newConv.id);
          return newConv.id;
        })
        .finally(() => {
          conversationCreationRef.current = null;
        });
    }

    return conversationCreationRef.current;
  };

  /* ── Create new conversation ─────────────────────────────────── */

  const createNewConversation = async () => {
    currentConversationIdRef.current = null;
    setCurrentConversationId(null);
    setMessages([]);
    localStorage.removeItem(STORAGE_KEY);

    try {
      await ensureConversation();
      textareaRef.current?.focus();
    } catch (error) {
      console.error("Failed to create new conversation:", error);
      setLoadError("Unable to create a new chat. Please try again.");
    }
  };

  /* ── Core queue processor: processes messages one at a time ───── */

  const processQueue = async () => {

    // Never run two workers concurrently — a new one starts only after the

    // previous message finishes (or the queue is drained by stopGeneration).

    if (processingRef.current) return;

    const currentMessage = messageQueueRef.current.shift();

    if (!currentMessage) return;

    processingRef.current = true;

    setIsProcessing(true);

    setMessageQueue([...messageQueueRef.current]);

    const { id, userMessage, conversationId, mode } = currentMessage;

    const controller = new AbortController();

    setAbortController(controller);

    let responseStartedAt = null;
    let elapsedTimer = null;

    try {

      // Mark the user message as processing (not queued anymore)

      setMessages((prev) => prev.map((msg) =>
        msg.id === id || msg.requestId === id ? { ...msg, status: "processing" } : msg

      ));

      // Use the conversation captured at enqueue time, falling back to the

      // live id (covers the very first message creating the conversation).

      const convId = conversationId || currentConversationIdRef.current;

      // Use streaming endpoint for faster perceived latency

      const apiBase = import.meta.env.VITE_API_URL || (import.meta.env.PROD ? "/api" : "http://127.0.0.1:8000");
      const token = localStorage.getItem("token");
      responseStartedAt = monotonicNow();
      setActiveElapsedMs(0);
      elapsedTimer = window.setInterval(() => {
        setActiveElapsedMs(monotonicNow() - responseStartedAt);
      }, 100);
      const response = await fetch(`${apiBase}/ai/chat/stream`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ question: userMessage, conversation_id: convId, mode }),
        signal: controller.signal,
      });

      // Read the SSE stream incrementally instead of waiting for the whole response.

      if (!response.ok) throw new Error(`Chat request failed (${response.status})`);
      if (!response.body) throw new Error("Streaming response is unavailable.");

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let fullAnswer = "";
      const appendAssistantChunk = (chunk) => {
        if (!chunk) return;
        fullAnswer += chunk;
        setMessages((prev) => prev.map((msg) =>
          msg.requestId === id ? { ...msg, content: fullAnswer, status: "processing" } : msg
        ));
      };

      while (true) {
        const { done, value } = await reader.read();
        buffer += decoder.decode(value || new Uint8Array(), { stream: !done });

        let separator = buffer.indexOf("\n\n");
        while (separator >= 0) {
          const event = buffer.slice(0, separator);
          buffer = buffer.slice(separator + 2);
          const eventType = event.split("\n").find((line) => line.startsWith("event: "))?.slice(7);
          for (const line of event.split("\n")) {
            if (!line.startsWith("data: ")) continue;
            const data = line.slice(6);
            if (data === "[DONE]") continue;
            try {
              const parsed = JSON.parse(data);
              if (eventType === "metrics" && Number.isFinite(parsed?.response_time_ms)) {
                setMessages((prev) => prev.map((msg) =>
                  msg.requestId === id ? { ...msg, responseTimeMs: parsed.response_time_ms } : msg
                ));
              } else {
                appendAssistantChunk(parsed);
              }
            } catch {
              if (eventType !== "metrics") appendAssistantChunk(data);
            }
          }
          separator = buffer.indexOf("\n\n");
        }

        if (done) break;
      }

      const failed = fullAnswer.includes("SOCRA AI Unavailable") || fullAnswer.includes("Unable to contact Ollama");
      setMessages((prev) => prev.map((msg) => {
        if (msg.id === id || msg.requestId === id) return { ...msg, status: failed ? "failed" : "completed" };
        return msg;
      }));

      // Refresh the sidebar list (title/preview) without touching messages.

      await refreshConversationList();

    } catch (error) {

      if (error.name === "CanceledError" || error.name === "AbortError") {

        // If aborted, mark the message as cancelled in the UI

        setMessages((prev) => prev.map((msg) =>

          msg.id === id || msg.requestId === id
            ? { ...msg, status: "cancelled", content: msg.role === "assistant" ? "Generation stopped." : msg.content }
            : msg

        ));

      } else {

        // Error occurred — mark the message failed and show an error reply

        setMessages((prev) => prev.map((msg) =>

          msg.id === id || msg.requestId === id
            ? { ...msg, status: "failed", content: msg.role === "assistant" ? "Unable to generate a response. Please try again." : msg.content }
            : msg
        ));

      }

    } finally {

      if (elapsedTimer !== null) window.clearInterval(elapsedTimer);
      if (responseStartedAt !== null) {
        const responseTimeMs = Math.round(monotonicNow() - responseStartedAt);
        setMessages((prev) => prev.map((msg) =>
          msg.requestId === id && msg.responseTimeMs == null ? { ...msg, responseTimeMs } : msg
        ));
      }
      setActiveElapsedMs(0);

      setAbortController(null);

      setIsProcessing(false);

      processingRef.current = false;

      // Drive the next queued message, if any (FIFO).

      if (messageQueueRef.current.length > 0) {

        processQueue();

      }

    }

  };

  /* ── Send message to AI: enqueues instead of blocking ────────── */

  const askAI = async (text = question) => {

    if (!text.trim()) return;

    const userMessage = text.trim();

    setQuestion("");

    // Create unique ID for tracking this message in queue

    const messageId = globalThis.crypto.randomUUID();

    // Immediately show user message in UI with QUEUED status

    const userMsg = {

      role: "user",

      content: userMessage,

      time: new Date().toISOString(),

      id: messageId,

      status: "queued" // "queued" | "processing" | "cancelled"

    };

    const assistantMessage = {
      role: "assistant",
      content: "",
      time: new Date().toISOString(),
      status: "queued",
      requestId: messageId,
      mode: chatMode,
    };

    setMessages((prev) => [...prev, userMsg, assistantMessage]);

    try {
      // Persist the conversation before sending so every message belongs to a
      // stable conversation and appears in Recent Chats, including first use.
      const conversationId = await ensureConversation();
      const shortTitle = userMessage.length > 48
        ? `${userMessage.slice(0, 45).trimEnd()}...`
        : userMessage;
      setConversations((prev) => {
        const existing = prev.find((item) => item.id === conversationId);
        const updated = {
          ...(existing || {}),
          id: conversationId,
          title: existing?.title === "New Conversation" || !existing?.title
            ? shortTitle
            : existing.title,
          last_message_content: userMessage,
          message_count: (existing?.message_count || 0) + 1,
        };
        return [updated, ...prev.filter((item) => item.id !== conversationId)];
      });
      messageQueueRef.current.push({ id: messageId, userMessage, conversationId, mode: chatMode });
      setMessageQueue([...messageQueueRef.current]);
      processQueue();
    } catch (error) {
      console.error("Could not save chat before sending:", error);
      setMessages((prev) => prev.map((msg) =>
        msg.id === messageId || msg.requestId === messageId
          ? { ...msg, status: "failed", content: msg.role === "assistant" ? "Could not save this message. Please try again." : msg.content }
          : msg
      ));
      setLoadError("Could not save this chat. Check your connection and try again.");
    }

  };

  /* ── Stop generation ─────────────────────────────────────────── */

  const stopGeneration = () => {

    // Abort current processing request

    if (abortController) abortController.abort();

    // Clear entire queue when user stops generation

    messageQueueRef.current = [];

    setMessageQueue([]);

    processingRef.current = false;

    setIsProcessing(false);

    setAbortController(null);

    // Mark everything still waiting as cancelled so the UI stays truthful

    setMessages((prev) => prev.map((msg) =>

      msg.status === "queued" || msg.status === "processing"

        ? { ...msg, status: "cancelled" }

        : msg

    ));

  };

  const changeChatMode = (mode) => {
    setChatMode(mode);
    localStorage.setItem("socra_ai_chat_mode", mode);
  };

  /* ── Delete conversation ─────────────────────────────────────── */

  const deleteConversation = async (convId) => {

    try {

      const response = await api.delete(`/ai/conversations/${convId}`);
      if (!response.data?.success) {
        throw new Error(response.data?.error || "The conversation was not deleted.");
      }

      setConversations((prev) => prev.filter((c) => c.id !== convId));
      setSearchResults((prev) => prev === null ? null : prev.filter((c) => c.id !== convId));

      if (currentConversationId === convId) {

        const remaining = conversations.filter((c) => c.id !== convId);

        if (remaining.length > 0) await loadConversationMessages(remaining[0].id);

        else {

          setCurrentConversationId(null);
          currentConversationIdRef.current = null;

          setMessages([]);

          localStorage.removeItem(STORAGE_KEY);

        }

      }

    } catch (error) {

      console.error("Failed to delete conversation:", error);
      setLoadError(error.message || "Failed to delete conversation. Please try again.");

    }

    setDeleteConfirm(null);

    setActiveMenuId(null);

  };

  /* ── Delete all conversations ────────────────────────────────── */

  const deleteAllConversations = async () => {

    try {

      const response = await api.delete("/ai/conversations");
      if (!response.data?.success) {
        throw new Error(response.data?.error || "The conversations were not deleted.");
      }

      setConversations([]);
      setSearchResults(null);
      setSearchQuery("");

      setCurrentConversationId(null);
      currentConversationIdRef.current = null;

      setMessages([]);

      localStorage.removeItem(STORAGE_KEY);

    } catch (error) {

      console.error("Failed to delete all conversations:", error);
      setLoadError(error.message || "Failed to delete conversations. Please try again.");

    }

    setDeleteAllConfirm(false);

  };

  const clearCurrentConversation = async () => {
    if (!currentConversationId) return;
    if (isProcessing || messageQueueRef.current.length > 0) stopGeneration();

    try {
      const response = await api.post(`/ai/conversations/${currentConversationId}/clear`);
      if (!response.data?.success) {
        throw new Error(response.data?.error || "The conversation was not cleared.");
      }
      setMessages([]);
      setLoadError(null);
      await refreshConversationList();
    } catch (error) {
      console.error("Failed to clear conversation:", error);
      setLoadError(error.message || "Failed to clear conversation. Please try again.");
    }
  };

  /* ── Rename conversation ─────────────────────────────────────── */

  const renameConversation = async (convId) => {

    if (!renameValue.trim()) { setRenamingId(null); return; }

    try {

      const response = await api.patch(`/ai/conversations/${convId}`, { title: renameValue.trim() });
      if (!response.data?.success) {
        throw new Error(response.data?.error || "The conversation was not renamed.");
      }

      setConversations((prev) => prev.map((c) => c.id === convId ? { ...c, title: renameValue.trim() } : c));

    } catch (error) {

      console.error("Failed to rename conversation:", error);
      setLoadError(error.message || "Failed to rename conversation. Please try again.");

    }

    setRenamingId(null);

    setActiveMenuId(null);

  };

  /* ── Start rename ────────────────────────────────────────────── */

  const startRename = (convId) => {

    const conv = conversations.find((c) => c.id === convId);

    setRenamingId(convId);

    setRenameValue(conv?.title || "");

    setActiveMenuId(null);

  };

  /* ── Search conversations ────────────────────────────────────── */

  const handleSearch = async (query) => {

    setSearchQuery(query);

    if (!query.trim()) { setSearchResults(null); return; }

    try {

      const resp = await api.post("/ai/conversations/search", { query });

      if (resp.data?.success) setSearchResults(resp.data.conversations || []);

    } catch (error) {

      console.error("Failed to search conversations:", error);

    }

  };

  const displayConversations = searchResults !== null ? searchResults : conversations;

  /* ── Render ──────────────────────────────────────────────────── */

  return (

    <div className="w-full pb-6 space-y-6 select-none">

      <div className="flex justify-between items-center border-none m-0 pt-6">

        <PageHeader title="SOCRA AI CHAT" subtitle="Enterprise AI assistant for investigations, threat hunting, MITRE ATT&CK, Windows events and incident response." />

      </div>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-4 mt-6">

        {/* ── Left sidebar ──────────────────────────────────────── */}

        <div ref={sidebarRef} className="hidden xl:flex flex-col gap-4 h-[calc(100vh-14rem)]">

          {/* AI Modules card */}

          <div className="bg-slate-900/20 border border-slate-800/80 rounded-xl p-4 shadow-sm backdrop-blur-sm">

            <h2 className="text-xs font-bold uppercase tracking-wider mb-3 text-white">AI Modules</h2>

            <div className="space-y-2.5">

              <div className="flex items-center gap-2.5 text-xs font-semibold text-slate-300"><Shield size={14} className="text-slate-300 shrink-0" /><span>Investigation Engine</span></div>

              <div className="flex items-center gap-2.5 text-xs font-semibold text-slate-300"><Brain size={14} className="text-slate-300 shrink-0" /><span>MITRE ATT&CK Matrix</span></div>

              <div className="flex items-center gap-2.5 text-xs font-semibold text-slate-300"><Search size={14} className="text-slate-300 shrink-0" /><span>Threat Hunting Intel</span></div>

              <div className="flex items-center gap-2.5 text-xs font-semibold text-slate-300"><Terminal size={14} className="text-slate-300 shrink-0" /><span>Windows Log Parser</span></div>

              <div className="flex items-center gap-2.5 text-xs font-semibold text-slate-300"><FileWarning size={14} className="text-slate-300 shrink-0" /><span>Incident Response Flow</span></div>

            </div>

          </div>

          {/* Recent Chats panel */}

          <div className="flex-1 min-h-0 bg-slate-900/20 border border-slate-800/80 rounded-xl p-4 shadow-sm backdrop-blur-sm flex flex-col">

            {/* Header: New Chat + Delete All */}

            <div className="flex items-center gap-2 mb-3 shrink-0">

              <button onClick={createNewConversation} className="flex-1 flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-cyan-600/20 border border-slate-700/60 text-slate-300 hover:bg-cyan-600/30 hover:text-slate-200 text-xs font-bold uppercase tracking-wider transition-all duration-150">

                <Plus size={14} /><span>New Chat</span>

              </button>

              {conversations.length > 0 && (

                <button onClick={() => setDeleteAllConfirm(true)} title="Delete all chats" className="flex items-center justify-center p-2 rounded-lg bg-slate-900/40 border border-slate-800/40 text-slate-500 hover:text-red-400 hover:border-red-500/30 transition-all duration-150">

                  <Trash2 size={14} />

                </button>

              )}

            </div>

            {/* Search */}

            <div className="relative mb-3 shrink-0">

              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />

              <input

                type="text"

                value={searchQuery}

                onChange={(e) => handleSearch(e.target.value)}

                placeholder="Search chats..."

                className="w-full pl-8 pr-3 py-2 rounded-lg bg-slate-900/40 border border-slate-800/40 text-xs text-slate-300 placeholder:text-slate-500 outline-none focus:border-slate-500/50 transition-colors font-mono"

              />

              {searchQuery && (

                <button onClick={() => { setSearchQuery(""); setSearchResults(null); }} className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">

                  <X size={12} />

                </button>

              )}

            </div>

            {/* Section label */}

            <h2 className="text-[10px] font-bold uppercase tracking-wider mb-2 text-slate-500 shrink-0">Recent Chats</h2>

            {/* Chat list */}

            <div className="flex-1 overflow-y-auto" style={{ scrollbarWidth: "none", msOverflowStyle: "none" }}>

              <style dangerouslySetInnerHTML={{ __html: `div::-webkit-scrollbar { display: none !important; width: 0 !important; }` }} />

              {displayConversations.length === 0 && !loadingHistory && (

                <div className="flex flex-col items-center justify-center py-8 text-center">

                  <MessageCircle size={24} className="text-slate-700 mb-2" />

                  <p className="text-[11px] font-semibold text-slate-500">No conversations yet</p>

                  <p className="text-[10px] text-slate-600 mt-1 max-w-[150px]">Start an investigation with the SOCRA AI Copilot.</p>

                </div>

              )}

              {displayConversations.map((conv) => {

                const isActive = currentConversationId === conv.id;

                const preview = conv.last_message_content || "";

                const truncatedPreview = preview.length > 35 ? preview.substring(0, 35) + "..." : preview;

                return (

                  <div key={conv.id} className="relative group">

                    {renamingId === conv.id ? (

                      /* ── Inline rename row ──────────────────────── */

                      <div className="flex items-center gap-1.5 px-2 py-1.5 rounded-lg bg-slate-900/60 border border-slate-700/60">

                        <MessageSquare size={12} className="text-slate-300 shrink-0" />

                        <input

                          autoFocus

                          value={renameValue}

                          onChange={(e) => setRenameValue(e.target.value)}

                          onKeyDown={(e) => {

                            if (e.key === "Enter") renameConversation(conv.id);

                            if (e.key === "Escape") setRenamingId(null);

                          }}

                          onBlur={() => renameConversation(conv.id)}

                          className="flex-1 bg-transparent border-none text-xs text-slate-200 outline-none font-mono"

                        />

                      </div>

                    ) : (

                      /* ── Conversation row ─────────────────────── */

                      <div className={`w-full rounded-lg px-2.5 py-2 text-xs transition-all duration-100 flex items-center gap-2 ${
                        isActive
                          ? "bg-cyan-600/15 border border-cyan-500/25 text-slate-200"
                          : "border border-transparent text-slate-400 hover:text-white hover:bg-slate-800/40 hover:border-slate-700/30"
                      }`}>
                        <button
                          onClick={() => selectConversation(conv.id)}
                          className="min-w-0 flex-1 text-left flex items-center gap-2"
                        >
                          <MessageSquare size={12} className="shrink-0 opacity-50" />
                          <span className="min-w-0 flex-1">
                            <span className="block truncate font-semibold text-[11px] leading-tight">{conv.title || "New Investigation"}</span>
                            {truncatedPreview && (
                              <span className="mt-0.5 block truncate text-[10px] leading-tight text-slate-600">{truncatedPreview}</span>
                            )}
                          </span>
                        </button>
                        <div className="shrink-0 relative" onClick={(event) => event.stopPropagation()}>
                          <button
                            aria-label={`Chat actions for ${conv.title || "chat"}`}
                            onClick={() => setActiveMenuId(activeMenuId === conv.id ? null : conv.id)}
                            className="p-1 rounded text-slate-600 hover:text-slate-300 hover:bg-slate-700/50 transition-colors"
                          >
                            <MoreVertical size={12} />
                          </button>
                          {activeMenuId === conv.id && (
                            <div className="absolute right-0 top-full mt-1 z-50 bg-slate-800 border border-slate-700 rounded-lg shadow-2xl shadow-black/50 py-1 min-w-[120px]">
                              <button
                                onClick={() => startRename(conv.id)}
                                className="w-full flex items-center gap-2 px-3 py-1.5 text-[11px] text-slate-300 hover:bg-slate-700/80 hover:text-white transition-colors"
                              >
                                <Pencil size={11} />Rename
                              </button>
                              <button
                                onClick={() => { setDeleteConfirm(conv.id); setActiveMenuId(null); }}
                                className="w-full flex items-center gap-2 px-3 py-1.5 text-[11px] text-red-400 hover:bg-red-500/10 hover:text-red-300 transition-colors"
                              >
                                <Trash2 size={11} />Delete
                              </button>
                            </div>
                          )}
                        </div>

                      </div>

                    )}

                  </div>

                );

              })}

            </div>

          </div>

        </div>

        {/* ── Main conversation terminal ───────────────────────── */}

        <div className="xl:col-span-3 bg-slate-900/20 border border-slate-800/80 rounded-xl p-5 shadow-sm backdrop-blur-sm flex flex-col h-[calc(100vh-14rem)] relative">

          <div className="relative z-30 flex items-center justify-between pb-3 border-b border-slate-900/50 mb-4 shrink-0">

            <div>

              <h2 className="text-sm font-semibold text-slate-200">SOCRA AI</h2>

              <p className="text-[11px] text-slate-500 mt-0.5">Cybersecurity investigation assistant</p>

              <p className={`mt-1 flex items-center gap-1.5 text-[10px] ${
                chatMode === "socra_local" || aiStatus.available ? "text-emerald-400" : "text-amber-400"
              }`}>
                <span className={`inline-block h-1.5 w-1.5 rounded-full ${
                  chatMode === "socra_local" || aiStatus.available ? "bg-emerald-400" : "bg-amber-400"
                }`} />
                {chatMode === "socra_local"
                  ? "SOCRA Local AI · deterministic rules + local references"
                  : aiStatus.checking
                    ? "Checking Ollama…"
                    : aiStatus.available
                      ? `Ollama available${aiStatus.model ? ` · ${aiStatus.model}` : ""}`
                      : "Ollama unavailable · local SOC functions remain available"}
              </p>

            </div>

            <div className="flex items-center gap-2">

              <div className="flex items-center gap-2">
                <span className="hidden text-[10px] font-semibold text-slate-400 sm:inline">AI mode</span>
                <Dropdown
                  value={chatMode}
                  onChange={changeChatMode}
                  options={[
                    { value: "socra_local", label: "SOCRA Local AI" },
                    { value: "ollama", label: "Ollama" },
                  ]}
                  ariaLabel="AI chat mode"
                  className="w-40 sm:w-44"
                />
              </div>

              <button onClick={createNewConversation} className="xl:hidden flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600/20 border border-slate-700/60 text-slate-300 text-xs font-bold transition-all duration-150">

                <Plus size={13} /><span>New</span>

              </button>

              {currentConversationId && (

                <button
                  onClick={() => {
                    if (window.confirm("Clear all messages in this conversation?")) {
                      void clearCurrentConversation();
                    }
                  }}

                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900/40 border border-slate-800/80 text-slate-400 hover:text-red-400 text-xs font-bold transition-all duration-150"

                >

                  <Trash2 size={13} /><span>Clear</span>

                </button>

              )}

              {conversations.length > 0 && (
                <button
                  onClick={() => setDeleteAllConfirm(true)}
                  aria-label="Delete all chats"
                  title="Delete all chats"
                  className="xl:hidden flex items-center justify-center rounded-lg border border-slate-800/80 bg-slate-900/40 p-2 text-slate-400 hover:text-red-400"
                >
                  <Trash2 size={13} />
                </button>
              )}

            </div>

          </div>

          <div className="mb-3 flex items-center gap-2 overflow-x-auto pb-1 xl:hidden">
            <button
              onClick={createNewConversation}
              className="shrink-0 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs font-medium text-cyan-200"
            >
              + New chat
            </button>
            {conversations.map((conv) => (
              <div key={conv.id} className="flex max-w-56 shrink-0 items-center rounded-lg border border-slate-700 bg-slate-900/50">
                <button
                  onClick={() => selectConversation(conv.id)}
                  className={`min-w-0 truncate rounded-l-lg px-3 py-2 text-xs ${
                    currentConversationId === conv.id
                      ? "bg-cyan-500/10 text-cyan-100"
                      : "text-slate-400"
                  }`}
                  title={conv.title || "New Chat"}
                >
                  {conv.title || "New Chat"}
                </button>
                <button
                  aria-label={`Delete ${conv.title || "chat"}`}
                  title="Delete chat"
                  onClick={() => setDeleteConfirm(conv.id)}
                  className="shrink-0 rounded-r-lg px-2 py-2 text-slate-500 hover:bg-red-500/10 hover:text-red-300"
                >
                  <X size={12} />
                </button>
              </div>
            ))}
          </div>

          {/* Messages area */}

          <div className="mx-auto flex w-full max-w-3xl flex-1 flex-col overflow-y-auto space-y-4 pr-1 mb-4 z-10 custom-scrollbar" style={{ scrollbarWidth: "thin" }}>

            {messages.length === 0 && !loadingHistory && (

              <div className="h-full flex flex-col items-center justify-center px-4 text-slate-600">

                <div className="mb-5 flex h-12 w-12 items-center justify-center rounded-2xl border border-cyan-500/20 bg-cyan-500/10">

                  <Bot size={24} className="text-cyan-300" />

                </div>

                <h2 className="mb-2 text-lg font-semibold text-slate-200">How can I help investigate?</h2>

                <p className="mb-6 max-w-md text-center text-xs text-slate-500">Ask for an alert explanation, MITRE mapping, investigation workflow, or Windows event analysis.</p>

                <div className="grid w-full max-w-2xl grid-cols-1 gap-2 md:grid-cols-3">

                  {[
                    ["SOC overview", "Summarize today's SOC status from local data"],
                    ["Recent alerts", "Show recent alerts and detections"],
                    ["Cases", "List recent cases"],
                    ["Investigations", "Show active investigations"],
                    ["Analyze a failed login", "Explain a repeated Windows 4625 failure from IP 192.0.2.10"],
                    ["Explain process activity", "Explain Windows Event 4688 and how to investigate suspicious process creation"],
                    ["Build response steps", "Create an evidence-preserving incident investigation checklist for a suspected brute-force attack"],
                  ].map(([title, prompt]) => (
                    <button key={title} onClick={() => askAI(prompt)} className="rounded-xl border border-slate-700/80 bg-slate-900/40 p-3 text-left text-xs text-slate-300 transition hover:border-cyan-500/40 hover:bg-slate-800/60">
                      <span className="mb-1 block font-semibold text-slate-200">{title}</span>
                      <span className="line-clamp-2 text-[11px] text-slate-500">{prompt}</span>
                    </button>
                  ))}

                </div>

              </div>

            )}

            {messages.map((msg, index) => (

              <div key={index} className={`flex w-full ${msg.role === "user" ? "justify-end" : "justify-start"}`}>

                <div className={`max-w-[85%] rounded-2xl px-4 py-3 text-sm leading-6 select-text ${

                  msg.role === "user"

                    ? "bg-cyan-600/15 border border-cyan-500/20 text-cyan-100 shadow-sm"

                    : "w-full border-b border-slate-800/60 pb-5 text-slate-200"

                }`}>

                  <div className="flex items-center gap-2 mb-1.5 text-[10px] opacity-60 font-mono font-bold">

                      {msg.role === "assistant" ? <Bot size={12} className="text-slate-300" /> : <Send size={11} className="text-slate-300" />}
                      <span>{msg.role === "user" ? "ANALYST" : msg.mode === "ollama" && !msg.content?.includes("Ollama is unavailable") ? "OLLAMA" : "SOCRA LOCAL AI"}</span>
                    {msg.role === "assistant" && (msg.responseTimeMs != null || (msg.status === "processing" && isProcessing)) && (
                      <span className="text-cyan-300/80">
                        &bull; {msg.mode === "ollama" ? "Ollama response" : "Local response"}{" "}
                        {((msg.responseTimeMs ?? activeElapsedMs) / 1000).toFixed(1)}s
                      </span>
                    )}

                    <span>&bull;</span>

                    <span>{msg.time ? new Date(msg.time).toLocaleTimeString("en-GB", { hour12: false }) : ""}</span>

                    {msg.status === "queued" && <span className="text-yellow-400 ml-1">&bull; QUEUED</span>}

                    {msg.status === "processing" && <span className="text-blue-400 ml-1">&bull; PROCESSING</span>}

                    {msg.status === "cancelled" && <span className="text-gray-400 ml-1">&bull; CANCELLED</span>}

                    {msg.status === "failed" && <span className="text-red-400 ml-1">&bull; FAILED</span>}

                  </div>

                  {msg.role === "assistant" ? (
                    <div className="selection:bg-cyan-500/20">
                      {msg.content
                        ? <StructuredMessage content={msg.content} />
                        : <span className="animate-pulse text-xs text-slate-400">{msg.status === "queued" ? "Waiting to respond…" : "Thinking…"}</span>}
                    </div>
                  ) : (
                    <div className="whitespace-pre-wrap text-[13px] leading-6 text-slate-200 selection:bg-cyan-500/20">
                      {msg.content}
                    </div>
                  )}

                </div>

              </div>

            ))}

            {isProcessing && (

              <div className="flex justify-start w-full">

                <div className="max-w-[85%] rounded-xl px-4 py-3 text-xs font-mono bg-slate-950/30 border border-slate-800/60 text-slate-500 flex items-center gap-2">

                  <Loader2 size={14} className="text-slate-400/70 animate-spin" />

                  <span className="flex items-center gap-1">

                    <span className="animate-pulse">Generating response</span>

                    <span className="animate-pulse">...</span>

                    {messageQueue.length > 0 && <span className="text-slate-300">({messageQueue.length} in queue)</span>}

                  </span>

                </div>

              </div>

            )}

            <div ref={messagesEndRef} />

          </div>

          {/* Error banner */}

          {loadError && (

            <div className="mb-3 px-4 py-2 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs font-mono flex items-center justify-between">

              <span>{loadError}</span>

              <button onClick={() => { setLoadError(null); setLoadingHistory(true); initializeChat(); }} className="flex items-center gap-1 px-2 py-1 rounded bg-red-500/20 hover:bg-red-500/30 text-red-300 text-[10px] font-bold">

                <RotateCcw size={10} />Retry

              </button>

            </div>

          )}

          {/* Input area */}

          <div className="mx-auto w-full max-w-3xl pt-4 border-t border-slate-900/50 shrink-0 z-10">

            <div className="relative flex items-end rounded-2xl border border-slate-700/80 bg-slate-950/60 shadow-lg shadow-black/10 overflow-hidden focus-within:border-cyan-500/50 transition-colors duration-150">

              <textarea

                ref={textareaRef}

                rows={2}

                value={question}

                onChange={(e) => setQuestion(e.target.value)}

                onKeyDown={(e) => {

                  // ALWAYS allow Enter to send messages - NEVER block, even while processing

                  if (e.key === "Enter" && !e.shiftKey) {

                    e.preventDefault();

                    askAI(); // This is safe - askAI enqueues and never blocks

                  }

                }}

                placeholder={isProcessing ? "Add another message to queue..." : "Message AI Assistant..."}

                disabled={false} // Never disable the textarea - users can always send messages

                className="w-full bg-transparent text-xs p-3.5 pr-20 resize-none outline-none text-slate-200 placeholder:text-slate-500 font-mono"

              />

              <div className="absolute right-2 bottom-2 shrink-0 flex items-center gap-1.5">

                {isProcessing ? (

                  <button onClick={stopGeneration} className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-red-600/80 text-white hover:bg-red-500 text-xs font-bold transition-all duration-150 shadow-md">

                    <StopCircle size={13} /><span>Stop All</span>

                  </button>

                ) : (

                  <button

                    disabled={!question.trim()} // Only disable if input is empty - always allow sending when there's text

                    onClick={() => askAI()}

                    className="flex items-center justify-center p-2 rounded-lg bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-20 disabled:cursor-not-allowed transition-all duration-150 shadow-md"

                  >

                    <Send size={14} />

                  </button>

                )}

              </div>

            </div>

            <p className="text-[10px] text-slate-600 mt-2 font-mono text-center">Enter to send &bull; Shift+Enter for new line</p>

          </div>

        </div>

      </div>

      {/* ── Delete single confirmation ──────────────────────────── */}

      {deleteConfirm && (

        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">

          <div className="bg-slate-900 border border-slate-700 rounded-xl p-6 shadow-2xl max-w-sm w-full mx-4">

            <h3 className="text-sm font-bold text-white mb-2">Delete this conversation?</h3>

            <p className="text-xs text-slate-400 mb-5">This action cannot be undone. All messages will be permanently deleted.</p>

            <div className="flex gap-3 justify-end">

              <button onClick={() => setDeleteConfirm(null)} className="px-4 py-2 rounded-lg bg-slate-800 border border-slate-700 text-xs font-bold text-slate-300 hover:bg-slate-700 transition-colors">Cancel</button>

              <button onClick={() => deleteConversation(deleteConfirm)} className="px-4 py-2 rounded-lg bg-red-600 text-xs font-bold text-white hover:bg-red-500 transition-colors">Delete</button>

            </div>

          </div>

        </div>

      )}

      {/* ── Delete all confirmation ─────────────────────────────── */}

      {deleteAllConfirm && (

        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">

          <div className="bg-slate-900 border border-slate-700 rounded-xl p-6 shadow-2xl max-w-sm w-full mx-4">

            <h3 className="text-sm font-bold text-white mb-2">Delete all conversations?</h3>

            <p className="text-xs text-slate-400 mb-5">This will permanently delete all {conversations.length} conversation{conversations.length !== 1 ? "s" : ""} and their messages. This action cannot be undone.</p>

            <div className="flex gap-3 justify-end">

              <button onClick={() => setDeleteAllConfirm(false)} className="px-4 py-2 rounded-lg bg-slate-800 border border-slate-700 text-xs font-bold text-slate-300 hover:bg-slate-700 transition-colors">Cancel</button>

              <button onClick={deleteAllConversations} className="px-4 py-2 rounded-lg bg-red-600 text-xs font-bold text-white hover:bg-red-500 transition-colors">Delete All</button>

            </div>

          </div>

        </div>

      )}

    </div>

  );

}

export default AIChat;
