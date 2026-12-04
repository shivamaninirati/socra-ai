import asyncio
import json
import time
from functools import partial
from typing import Any, Literal

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.ai.ai_engine import AIEngine
from app.ai.cybersecurity_engine import CybersecurityEngine
from app.ai.knowledge_service import KnowledgeService
from app.auth.dependencies import get_current_user, require_admin, require_roles
from app.chat.chat_service import ChatService
from app.storage.sqlite_storage import sqlite_storage

router = APIRouter(prefix="/ai", tags=["AI"], dependencies=[Depends(get_current_user)])

ai = AIEngine()
chat = ChatService()
knowledge = KnowledgeService()

# Backend FIFO queue for processing Ollama requests - per conversation to prevent cross-talk
# Key: conversation_id, Value: asyncio.Queue to process messages sequentially
conversation_queues: dict[str, asyncio.Queue[Any]] = {}
# Track which conversation queues are actively being processed
processing_conversations: set[str] = set()

# Idle timeout for the per-conversation queue worker (seconds). After this
# long with no new messages the worker shuts down and is re-spawned on demand.
# Increased from 2s to 30s to prevent premature worker shutdown during normal
# conversation pauses.
QUEUE_IDLE_TIMEOUT_SECONDS = 30.0

# Upper bound on how long a /chat request waits for its own queued answer.
# Reduced from 600s to 60s to match the Ollama timeout and recover faster.
CHAT_TIMEOUT_SECONDS = 60

MAX_CONVERSATION_HISTORY_MESSAGES = 20


class InvestigationRequest(BaseModel):
    event: dict
    investigation_id: str | None = None


class ChatRequest(BaseModel):
    question: str
    mode: Literal["socra_local", "ollama"] = "socra_local"


@router.get("/health")
def ai_health():
    """Clear service/model availability status.

    Checked BEFORE any investigation so the UI can show a useful error
    instead of loading forever when Ollama is down.
    """
    return ai.health()


class KnowledgeSearchRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    limit: int = Field(default=3, ge=1, le=10)


@router.post("/knowledge/search")
def search_knowledge(request: KnowledgeSearchRequest):
    """Search repository-bundled trusted cybersecurity references."""
    return {"success": True, **knowledge.search(request.question, limit=request.limit)}


@router.get("/metrics")
def ai_metrics(_admin: dict = Depends(require_admin)):
    """Return process-local provider latency, failure, timeout and cache metrics."""
    return {"providers": AIEngine.metrics_snapshot()}


@router.post("/investigate")
def investigate(request: InvestigationRequest):
    try:
        investigation = None
        if request.investigation_id:
            investigation = sqlite_storage.get_investigation(request.investigation_id)

        analysis = ai.investigate(request.event, investigation=investigation)

        if not analysis.get("success"):
            return analysis

        return {
            "success": True,
            "available": analysis.get("available", True),
            "mode": analysis.get("mode", "provider"),
            "provider": analysis.get("provider"),
            "model": analysis.get("model"),
            "analysis": analysis.get("analysis"),
            "evidence": analysis.get("evidence"),
            "confidence": analysis.get("confidence"),
            "deterministic_result": analysis.get("deterministic_result"),
        }

    except Exception as e:
        import logging

        logging.getLogger(__name__).error("AI investigation failed: %s", e, exc_info=True)
        return {
            "success": False,
            "available": False,
            "error": "The AI investigation service failed unexpectedly.",
            "detail": "The AI investigation service failed unexpectedly.",
        }


class SecurityAnalysisRequest(BaseModel):
    event: dict[str, Any] | None = None
    question: str | None = Field(default=None, max_length=4000)


@router.post("/analyze")
def analyze_security_request(request: SecurityAnalysisRequest):
    """Fast evidence-based SOC analysis with no external provider dependency."""
    if request.event:
        return CybersecurityEngine.analyze_event(request.event)
    if request.question:
        answer = CybersecurityEngine.simple_answer(request.question)
        if answer:
            return answer
        return {
            "success": True,
            "available": False,
            "mode": "offline_deterministic",
            "provider": "Deterministic local rules",
            "routed_to_llm": False,
            "summary": "This request requires contextual or incident-specific reasoning.",
            "threat_classification": "Analysis required",
            "severity": "Informational",
            "evidence_observed": ["No local event evidence was supplied in this request."],
            "analysis_and_reasoning": "Deterministic rules did not match; use the normal streaming chat endpoint for deeper model-assisted analysis.",
            "mitre_attack": [],
            "confidence": {"level": "Low", "basis": "No evidence was supplied."},
            "recommended_investigation_steps": [
                "Provide structured event data or relevant telemetry."
            ],
            "recommended_response_actions": ["No autonomous response action is recommended."],
            "source_references": ["SOCRA deterministic analysis engine"],
            "limitations": [
                "Local rules did not match this question. No AI provider was called and no external request was made."
            ],
        }
    return {"success": False, "error": "Provide an event or a question."}


class ChatWithConversationRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    conversation_id: str | None = None
    context: dict | None = None
    mode: Literal["socra_local", "ollama"] = "socra_local"


class NewConversationRequest(BaseModel):
    title: str = "New Conversation"
    context: dict = {}


class RenameConversationRequest(BaseModel):
    title: str


class SearchConversationsRequest(BaseModel):
    query: str


async def process_conversation_queue(conversation_id, user_id):
    """Background worker that processes queued messages for one conversation sequentially.

    Runs as a long-lived asyncio task: it blocks on queue.get() so messages
    enqueued while it is idle are never missed, and it exits only after the
    queue has been empty for QUEUE_IDLE_TIMEOUT_SECONDS. Each queued item
    carries an asyncio.Future that the submitting /chat request awaits, so
    every request receives its own answer once processed.
    """
    if conversation_id in processing_conversations:
        return

    processing_conversations.add(conversation_id)
    queue = conversation_queues.get(conversation_id)

    try:
        while True:
            # Block until the next message arrives; exit only after an idle
            # period so per-conversation workers do not linger forever.
            try:
                item = await asyncio.wait_for(queue.get(), timeout=QUEUE_IDLE_TIMEOUT_SECONDS)
            except TimeoutError:
                if queue.empty():
                    break
                continue

            request_question = item["question"]
            request_context = item.get("context")
            request_mode = item.get("mode", "socra_local")
            result_future = item.get("future")

            try:
                # Add user message to conversation
                sqlite_storage.add_message(conversation_id, "user", request_question)
                # Flush so user message is persisted before AI response starts
                sqlite_storage.flush(timeout=3.0)

                # Auto-generate title from first user message
                conv_check = sqlite_storage.get_conversation(conversation_id, user_id)
                if conv_check and (
                    not conv_check.get("title") or conv_check.get("title") == "New Conversation"
                ):
                    auto_title = request_question[:80].strip()
                    if len(request_question) > 80:
                        last_space = auto_title.rfind(" ")
                        if last_space > 40:
                            auto_title = auto_title[:last_space]
                        auto_title += "..."
                    sqlite_storage.update_conversation_title(conversation_id, auto_title)

                # Fetch conversation history for multi-turn context
                history_messages = sqlite_storage.get_conversation_messages(
                    conversation_id, user_id, limit=MAX_CONVERSATION_HISTORY_MESSAGES
                )
                # Format history for ChatService (exclude the just-added user
                # message since it will be the 'question' parameter)
                conversation_history = []
                for msg in history_messages[:-1]:  # skip the last message (just-added user msg)
                    conversation_history.append({"role": msg["role"], "content": msg["content"]})

                # Run blocking Ollama call in thread pool to avoid blocking event loop
                # Add a timeout around the Ollama call to prevent indefinite hangs
                loop = asyncio.get_running_loop()
                try:
                    answer = await asyncio.wait_for(
                        loop.run_in_executor(
                            None,
                            partial(
                                chat.ask,
                                request_question,
                                conversation_history=conversation_history,
                                context=request_context,
                                mode=request_mode,
                            ),
                        ),
                        timeout=CHAT_TIMEOUT_SECONDS,
                    )
                except TimeoutError:
                    answer = (
                        "# SOCRA AI Unavailable\n\n"
                        f"Request timed out after {CHAT_TIMEOUT_SECONDS} seconds. "
                        "The model may be too slow or the prompt too complex."
                    )
                except Exception as exc:
                    import logging

                    logging.getLogger(__name__).error(
                        "Queued AI generation failed (%s)", type(exc).__name__, exc_info=True
                    )
                    answer = (
                        "# SOCRA AI Unavailable\n\n"
                        "AI generation failed safely. Check the provider status and try again."
                    )

                # Ollama returns a clearly-marked error banner (never an answer)
                # when the service/model is unavailable or the request times out.
                if "# SOCRA AI Unavailable" in answer or "Unable to contact Ollama" in answer:
                    sqlite_storage.add_message(
                        conversation_id, "assistant", answer, status="failed"
                    )
                    sqlite_storage.flush(timeout=3.0)
                    result = {
                        "success": False,
                        "available": False,
                        "provider": "Ollama",
                        "error": answer,
                        "detail": "Ollama could not answer the question (unavailable or timed out).",
                    }
                else:
                    # Add AI response to conversation
                    sqlite_storage.add_message(
                        conversation_id, "assistant", answer, status="completed"
                    )
                    # Flush so the frontend immediately sees persisted messages
                    sqlite_storage.flush(timeout=3.0)
                    result = {"success": True, "answer": answer}
            except Exception as exc:
                import logging

                logging.getLogger(__name__).error(
                    "[AI_CHAT_QUEUE] Error processing message (%s)",
                    type(exc).__name__,
                    exc_info=True,
                )
                # Add error message to conversation
                sqlite_storage.add_message(
                    conversation_id,
                    "assistant",
                    "Unable to generate a response. Check the provider status and try again.",
                    status="failed",
                )
                sqlite_storage.flush(timeout=3.0)
                result = {
                    "success": False,
                    "error": "Unable to generate a response. Check the provider status and try again.",
                }
            finally:
                # Resolve the waiting request (no-op if it timed out/disconnected)
                if result_future is not None and not result_future.done():
                    result_future.set_result({**result, "conversation_id": conversation_id})
                queue.task_done()
    finally:
        processing_conversations.discard(conversation_id)
        # Safety net: if a request raced with our exit and enqueued a message,
        # hand the queue over to a fresh worker instead of orphaning the item.
        queue = conversation_queues.get(conversation_id)
        if queue is not None and not queue.empty():
            asyncio.create_task(process_conversation_queue(conversation_id, user_id))
        else:
            conversation_queues.pop(conversation_id, None)


@router.post("/chat")
async def ai_chat(
    request: ChatWithConversationRequest,
    user: dict = Depends(get_current_user),
    _role: dict = Depends(require_roles("admin", "soc_manager", "tier1_analyst", "tier2_analyst")),
):
    """Submit a chat message and wait for its own queued answer.

    Messages are enqueued in a per-conversation FIFO queue and processed one at
    a time by a background worker, so concurrent submissions never interleave
    and multi-turn context stays correct. The endpoint only waits for ITS OWN
    queue item - earlier requests go first, later ones queue up and each
    receives its own answer once processed.
    """
    user_id = user.get("sub") or user.get("user_id")

    if not request.question.strip():
        return {"success": False, "error": "Question cannot be empty."}

    try:
        # Get or create conversation
        conversation_id = request.conversation_id
        conversation = None

        if conversation_id:
            # Verify the conversation belongs to the current user
            conversation = sqlite_storage.get_conversation(conversation_id, user_id)

        if not conversation:
            # Create a new conversation if none exists or access was denied
            conversation = sqlite_storage.create_conversation(
                user_id, title="New Conversation", context=request.context
            )
            if not conversation or not sqlite_storage.flush(timeout=3.0):
                raise RuntimeError("The new conversation could not be persisted.")
            conversation_id = conversation["id"]

        # Per-conversation FIFO queue; the worker resolves each item's future
        if not isinstance(conversation_id, str) or not conversation_id:
            raise ValueError("Conversation ID could not be resolved")
        queue = conversation_queues.setdefault(conversation_id, asyncio.Queue())
        loop = asyncio.get_running_loop()
        result_future = loop.create_future()

        await queue.put(
            {
                "question": request.question,
                "context": request.context,
                "mode": request.mode,
                "future": result_future,
            }
        )

        # Start the worker if none is running for this conversation
        if conversation_id not in processing_conversations:
            asyncio.create_task(process_conversation_queue(conversation_id, user_id))

        # Wait for OUR message's answer (FIFO: earlier messages go first)
        result = await asyncio.wait_for(result_future, timeout=CHAT_TIMEOUT_SECONDS)
        return result

    except TimeoutError:
        import logging

        logging.getLogger(__name__).error(
            "[AI_CHAT] Timed out waiting for queued answer (conversation %s)",
            conversation_id,
        )
        return {
            "success": False,
            "error": "Timed out waiting for the AI response. Please try again.",
        }
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to queue chat request: %s", e, exc_info=True)
        return {
            "success": False,
            "error": str(e),
            "detail": "Failed to queue chat request.",
        }


@router.post("/chat/stream")
async def ai_chat_stream(
    request: ChatWithConversationRequest,
    user: dict = Depends(get_current_user),
    _role: dict = Depends(require_roles("admin", "soc_manager", "tier1_analyst", "tier2_analyst")),
):
    """Stream a chat response using Server-Sent Events (SSE) for faster perceived latency.

    This endpoint bypasses the queue and streams the response directly for lower latency
    on single messages. For production use with conversation history, consider using the
    queued /chat endpoint to maintain correct multi-turn ordering.
    """
    user_id = user.get("sub") or user.get("user_id")

    if not request.question.strip():
        return {"success": False, "error": "Question cannot be empty."}

    try:
        # Get or create conversation
        conversation_id = request.conversation_id
        conversation = None

        if conversation_id:
            conversation = sqlite_storage.get_conversation(conversation_id, user_id)

        if not conversation:
            conversation = sqlite_storage.create_conversation(
                user_id, title="New Conversation", context=request.context
            )
            if not conversation or not sqlite_storage.flush(timeout=3.0):
                raise RuntimeError("The new conversation could not be persisted.")
            conversation_id = conversation["id"]

        # Build message history for streaming
        history_messages = sqlite_storage.get_conversation_messages(
            conversation_id, user_id, limit=MAX_CONVERSATION_HISTORY_MESSAGES
        )
        conversation_history = []
        for msg in history_messages:
            conversation_history.append({"role": msg["role"], "content": msg["content"]})

        async def generate():
            try:
                # Save user message first
                sqlite_storage.add_message(
                    conversation_id, "user", request.question, metadata={"mode": request.mode}
                )
                sqlite_storage.flush(timeout=3.0)

                # Auto-generate title
                conv_check = sqlite_storage.get_conversation(conversation_id, user_id)
                if conv_check and (
                    not conv_check.get("title") or conv_check.get("title") == "New Conversation"
                ):
                    auto_title = request.question[:80].strip()
                    if len(request.question) > 80:
                        last_space = auto_title.rfind(" ")
                        if last_space > 40:
                            auto_title = auto_title[:last_space]
                        auto_title += "..."
                    sqlite_storage.update_conversation_title(conversation_id, auto_title)

                full_answer = ""
                generation_started = time.perf_counter()
                async for chunk in chat.ask_stream(
                    request.question,
                    conversation_history=conversation_history,
                    context=request.context,
                    mode=request.mode,
                ):
                    full_answer += chunk
                    yield f"data: {json.dumps(chunk)}\n\n"

                response_time_ms = round((time.perf_counter() - generation_started) * 1000)
                # Save assistant response (only if we actually got content —
                # a disconnected client cancels the generator, which raises
                # GeneratorExit inside the async for and skips this block,
                # so no empty message is persisted for a cancelled stream).
                if full_answer.strip():
                    sqlite_storage.add_message(
                        conversation_id,
                        "assistant",
                        full_answer,
                        metadata={
                            "mode": request.mode,
                            "response_time_ms": response_time_ms,
                        },
                        status="completed",
                    )
                    sqlite_storage.flush(timeout=3.0)

                yield (
                    "event: metrics\n"
                    f"data: {json.dumps({'response_time_ms': response_time_ms, 'mode': request.mode})}\n\n"
                )
                yield "data: [DONE]\n\n"

            except GeneratorExit:
                # Client disconnected mid-stream: stop the Ollama generation.
                # The generator's finally block in chat_with_history_stream
                # cancels the blocking thread + executor future. Re-raise so
                # Starlette closes the SSE response cleanly.
                raise
            except Exception as e:
                import logging

                logging.getLogger(__name__).error(
                    "AI chat stream failed (%s)", type(e).__name__, exc_info=True
                )
                error_msg = (
                    "# SOCRA AI Unavailable\n\n"
                    "The configured model could not complete this response. "
                    "Local deterministic analysis and reference answers remain available."
                )
                sqlite_storage.add_message(conversation_id, "assistant", error_msg, status="failed")
                if not sqlite_storage.flush(timeout=3.0):
                    logging.getLogger(__name__).error(
                        "Could not persist failed AI response for conversation %s",
                        conversation_id,
                    )
                yield f"data: {json.dumps(error_msg)}\n\n"
                yield "data: [DONE]\n\n"

        return StreamingResponse(
            generate(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to stream chat: %s", e, exc_info=True)
        return {
            "success": False,
            "error": str(e),
            "detail": "Failed to stream chat response.",
        }


@router.get("/conversations")
def get_conversations(user: dict = Depends(get_current_user)):
    """Get all chat conversations for the current user."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        conversations = sqlite_storage.get_user_conversations_with_count(user_id)
        return {"success": True, "conversations": conversations}
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to get conversations: %s", e, exc_info=True)
        return {"success": False, "error": "Failed to load conversations."}


@router.get("/conversations/{conversation_id}")
def get_conversation(conversation_id: str, user: dict = Depends(get_current_user)):
    """Get a specific conversation and its messages."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        # Verify ownership and get conversation
        conversation = sqlite_storage.get_conversation_with_count(conversation_id, user_id)
        if not conversation:
            return {
                "success": False,
                "error": "Conversation not found or access denied.",
            }

        # Get messages
        messages = sqlite_storage.get_conversation_messages(conversation_id, user_id)

        # Format messages for frontend
        formatted_messages = []
        for msg in messages:
            formatted_messages.append(
                {
                    "role": msg["role"],
                    "content": msg["content"],
                    "time": msg["timestamp"],
                    "status": msg.get("status", "completed"),
                    "mode": (msg.get("metadata") or {}).get("mode"),
                    "response_time_ms": (msg.get("metadata") or {}).get("response_time_ms"),
                }
            )

        return {
            "success": True,
            "conversation": conversation,
            "messages": formatted_messages,
        }
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to get conversation: %s", e, exc_info=True)
        return {"success": False, "error": "Failed to load conversation."}


@router.post("/conversations/new")
def create_new_conversation(
    request: NewConversationRequest | None = None,
    user: dict = Depends(get_current_user),
    _role: dict = Depends(require_roles("admin", "soc_manager", "tier1_analyst", "tier2_analyst")),
):
    """Create a new empty conversation."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        title = request.title if request else "New Conversation"
        context = request.context if request else {}
        conversation = sqlite_storage.create_conversation(user_id, title, context)
        if not conversation or not sqlite_storage.flush(timeout=3.0):
            return {"success": False, "error": "Could not save the new chat. Please try again."}
        return {"success": True, "conversation": conversation}
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to create conversation: %s", e, exc_info=True)
        return {"success": False, "error": "Failed to create new conversation."}


@router.post("/conversations/{conversation_id}/clear")
def clear_conversation(
    conversation_id: str,
    user: dict = Depends(get_current_user),
    _role: dict = Depends(require_roles("admin", "soc_manager", "tier1_analyst", "tier2_analyst")),
):
    """Clear all messages from a conversation."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        success = sqlite_storage.clear_conversation(conversation_id, user_id)
        if success:
            return {"success": True}
        return {
            "success": False,
            "error": "Failed to clear conversation or access denied.",
        }
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to clear conversation: %s", e, exc_info=True)
        return {"success": False, "error": "Failed to clear conversation."}


@router.delete("/conversations/{conversation_id}")
def delete_conversation(
    conversation_id: str,
    user: dict = Depends(get_current_user),
    _role: dict = Depends(require_roles("admin", "soc_manager", "tier1_analyst", "tier2_analyst")),
):
    """Delete a conversation and all its messages."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        success = sqlite_storage.delete_conversation(conversation_id, user_id)
        if success:
            return {"success": True}
        return {
            "success": False,
            "error": "Failed to delete conversation or access denied.",
        }
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to delete conversation: %s", e, exc_info=True)
        return {"success": False, "error": "Failed to delete conversation."}


@router.patch("/conversations/{conversation_id}")
def rename_conversation(
    conversation_id: str,
    request: RenameConversationRequest,
    user: dict = Depends(get_current_user),
    _role: dict = Depends(require_roles("admin", "soc_manager", "tier1_analyst", "tier2_analyst")),
):
    """Rename a conversation."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        if not request.title.strip():
            return {"success": False, "error": "Title cannot be empty."}
        success = sqlite_storage.rename_conversation(
            conversation_id, user_id, request.title.strip()
        )
        if success:
            return {"success": True}
        return {
            "success": False,
            "error": "Failed to rename conversation or access denied.",
        }
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to rename conversation: %s", e)
        return {"success": False, "error": "Failed to rename conversation."}


@router.post("/conversations/search")
def search_conversations(
    request: SearchConversationsRequest, user: dict = Depends(get_current_user)
):
    """Search conversations by title or message content."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        conversations = sqlite_storage.search_conversations(user_id, request.query)
        return {"success": True, "conversations": conversations}
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to search conversations: %s", e)
        return {"success": False, "error": "Failed to search conversations."}


@router.delete("/conversations")
def delete_all_conversations(
    user: dict = Depends(get_current_user),
    _role: dict = Depends(require_roles("admin", "soc_manager", "tier1_analyst", "tier2_analyst")),
):
    """Delete all conversations for the current user."""
    user_id = user.get("sub") or user.get("user_id")
    try:
        sqlite_storage.flush(timeout=3.0)
        success = sqlite_storage.delete_all_conversations(user_id)
        sqlite_storage.flush(timeout=3.0)
        if success:
            return {"success": True}
        return {"success": False, "error": "Failed to delete conversations."}
    except Exception as e:
        import logging

        logging.getLogger(__name__).error("Failed to delete all conversations: %s", e)
        return {"success": False, "error": "Failed to delete all conversations."}
