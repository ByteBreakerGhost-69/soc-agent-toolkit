"""Language model providers behind one small interface.

Claude is used through the official Anthropic SDK. Everybody else speaks the
OpenAI chat completions protocol: OpenAI, Google Gemini, Groq, OpenRouter,
DeepSeek, a local Ollama, or any server given by URL.

Which provider is used, first match wins:
  1. SOC_AI_PROVIDER, 2. the choice saved by ``soc-agent setup`` or ``model``,
  3. Claude, when its key is set.
A key for another service that happens to be in the environment is never enough
to send log data there: that provider has to be chosen.
"""

from __future__ import annotations

import ipaddress
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import config, settings
from .logging_setup import get_logger

try:
    import anthropic
except ImportError:  # pragma: no cover
    anthropic = None  # type: ignore[assignment]

logger = get_logger(__name__)

MAX_TOKENS = 16_000
_RETRIES = 2


class AIError(RuntimeError):
    """The model cannot answer; the message is meant for the user."""


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    base_url: str | None  # None: Anthropic SDK
    needs_key: bool = True
    key_page: str = ""


PROVIDERS = {
    p.id: p
    for p in (
        Provider("claude", "Claude (Anthropic)", None, key_page="https://platform.claude.com/settings/keys"),
        Provider("openai", "OpenAI", "https://api.openai.com/v1", key_page="https://platform.openai.com/api-keys"),
        Provider(
            "gemini", "Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai",
            key_page="https://aistudio.google.com/apikey",
        ),
        Provider("groq", "Groq", "https://api.groq.com/openai/v1", key_page="https://console.groq.com/keys"),
        Provider("openrouter", "OpenRouter", "https://openrouter.ai/api/v1", key_page="https://openrouter.ai/keys"),
        Provider("deepseek", "DeepSeek", "https://api.deepseek.com", key_page="https://platform.deepseek.com/api_keys"),
        Provider("ollama", "Ollama (local)", "http://localhost:11434/v1", needs_key=False),
        Provider("custom", "Other OpenAI-compatible API", "", needs_key=False),
    )
}  # fmt: skip


@dataclass(frozen=True)
class Selection:
    provider: Provider
    model: str | None
    base_url: str | None

    @property
    def is_local(self) -> bool:
        """True when requests stay on this machine."""
        return bool(self.base_url) and _is_loopback(urlsplit(self.base_url or "").hostname)

    def problem(self) -> str | None:
        """What is missing before this provider can be used."""
        provider = self.provider
        if provider.id == "claude" and anthropic is None:
            return "The anthropic package is not installed."
        if provider.needs_key and not settings.api_key(provider.id):
            return f"{provider.label} needs an API key. Run 'soc-agent keys set {provider.id}'."
        if provider.id != "claude" and not self.base_url:
            return "No server address set. Run 'soc-agent setup'."
        if not self.model:
            return f"No model chosen for {provider.label}. Run 'soc-agent model {provider.id}'."
        return None


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def selection(provider_id: str | None = None) -> Selection | None:
    """The provider in effect, or None when nobody was chosen."""
    explicit = provider_id or os.environ.get("SOC_AI_PROVIDER") or settings.load().get("provider")
    if not explicit:
        if not settings.api_key("claude"):
            return None
        explicit = "claude"
    provider = PROVIDERS.get(str(explicit).lower())
    if provider is None:
        raise AIError(f"Unknown AI provider {explicit!r}. Choose one of: {', '.join(PROVIDERS)}")
    model = os.environ.get("SOC_TOOLKIT_MODEL") or settings.model_for(provider.id)
    if provider.id == "claude":
        return Selection(provider, model or config.DEFAULT_CLAUDE_MODEL, None)
    url = os.environ.get("SOC_AI_BASE_URL") or settings.base_url_for(provider.id) or provider.base_url
    return Selection(provider, model, url.rstrip("/") if url else None)


def problem() -> str | None:
    """Why AI features are unavailable, or None when they are ready."""
    try:
        chosen = selection()
    except AIError as exc:
        return str(exc)
    return chosen.problem() if chosen else "No AI provider is set up. Run 'soc-agent setup'."


def available() -> bool:
    return problem() is None


# --- Conversations ------------------------------------------------------------------------


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    error: str | None = None


@dataclass
class Reply:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)


class Conversation:
    """History in the provider's own format, so that nothing it sent gets lost on replay."""

    def __init__(self, system: str, tools: list[dict[str, Any]] | None = None) -> None:
        self.system = system
        self.tools = tools or []
        self.messages: list[dict[str, Any]] = []

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: list[tuple[ToolCall, str, bool]]) -> None:
        raise NotImplementedError

    def send(self) -> Reply:
        """Get the next reply and append it to the history."""
        raise NotImplementedError


class ClaudeConversation(Conversation):
    def __init__(self, chosen: Selection, system: str, tools: list[dict[str, Any]] | None = None) -> None:
        super().__init__(system, tools)
        self._model = chosen.model
        self._client: Any = anthropic.Anthropic(api_key=settings.api_key("claude"))

    def add_tool_results(self, results: list[tuple[ToolCall, str, bool]]) -> None:
        content = [
            {"type": "tool_result", "tool_use_id": call.id, "content": text, "is_error": is_error}
            for call, text, is_error in results
        ]
        self.messages.append({"role": "user", "content": content})

    def send(self) -> Reply:
        while True:
            response = self._request()
            if response.stop_reason == "refusal":
                raise AIError("The model declined to answer this.")
            if response.stop_reason == "max_tokens":
                raise AIError("The answer was cut off. Ask a narrower question.")
            self.messages.append({"role": "assistant", "content": response.content})
            if response.stop_reason != "pause_turn":
                break
        text = "\n".join(block.text for block in response.content if block.type == "text").strip()
        calls = []
        if response.stop_reason == "tool_use":  # at any other stop, calls may be incomplete
            calls = [ToolCall(b.id, b.name, dict(b.input)) for b in response.content if b.type == "tool_use"]
        return Reply(text, calls)

    def _request(self) -> Any:
        extra: dict[str, Any] = {"tools": self.tools, "cache_control": {"type": "ephemeral"}} if self.tools else {}
        try:
            return self._client.messages.create(
                model=self._model, max_tokens=MAX_TOKENS, system=self.system, messages=self.messages, **extra
            )
        except anthropic.AuthenticationError as exc:
            raise AIError("Claude rejected the API key. Run 'soc-agent keys set claude'.") from exc
        except anthropic.NotFoundError as exc:
            raise AIError(f"The model {self._model!r} is not available. Run 'soc-agent model claude'.") from exc
        except anthropic.RateLimitError as exc:
            raise AIError("The rate limit of Claude is reached. Try again in a minute.") from exc
        except anthropic.APIStatusError as exc:
            raise AIError(f"Claude returned an error ({exc.status_code}): {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise AIError("Claude is not reachable.") from exc


class OpenAIConversation(Conversation):
    """Any server with the OpenAI chat completions protocol."""

    def __init__(self, chosen: Selection, system: str, tools: list[dict[str, Any]] | None = None) -> None:
        super().__init__(system, tools)
        self._chosen = chosen
        self.messages = [{"role": "system", "content": system}]
        self._tools = [
            {
                "type": "function",
                "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]},
            }
            for t in self.tools
        ]

    def add_tool_results(self, results: list[tuple[ToolCall, str, bool]]) -> None:
        # Results already say "Error: ..."; the protocol has no error flag.
        self.messages += [{"role": "tool", "tool_call_id": call.id, "content": text} for call, text, _ in results]

    def send(self) -> Reply:
        payload: dict[str, Any] = {"model": self._chosen.model, "messages": self.messages}
        if self._tools:
            payload["tools"] = self._tools
        body = _call(self._chosen, "POST", "/chat/completions", payload)
        try:
            choice = body["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise AIError(f"{self._chosen.provider.label} sent an unexpected response.") from exc
        reason = choice.get("finish_reason")
        if reason == "content_filter" or message.get("refusal"):
            raise AIError("The model declined to answer this.")
        if reason == "length":
            raise AIError("The answer was cut off. Ask a narrower question or choose a model with a larger limit.")
        self.messages.append({**message, "role": "assistant"})
        calls = [_parse_call(i, raw) for i, raw in enumerate(message.get("tool_calls") or [])]
        return Reply(str(message.get("content") or "").strip(), calls)


def _parse_call(index: int, raw: dict[str, Any]) -> ToolCall:
    function = raw.get("function") or {}
    call = ToolCall(str(raw.get("id") or f"call_{index}"), str(function.get("name")), {})
    arguments = function.get("arguments")
    try:
        parsed = json.loads(arguments) if isinstance(arguments, str) and arguments.strip() else arguments or {}
        if not isinstance(parsed, dict):
            raise ValueError
        call.arguments = parsed
    except ValueError:
        call.error = "Error: the arguments are not a valid JSON object"
    return call


def _call(chosen: Selection, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
    """One request with retries. Errors name the provider, never the key."""
    label = chosen.provider.label
    url = f"{chosen.base_url}{path}"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AIError(f"The server address of {label} is not a valid http(s) URL.")
    headers = {}
    key = settings.api_key(chosen.provider.id) if chosen.provider.id in settings.KEY_VARS else None
    if key:
        if parts.scheme != "https" and not chosen.is_local:
            raise AIError("Refusing to send an API key over plain http. Use an https address.")
        headers["Authorization"] = f"Bearer {key}"

    for attempt in range(_RETRIES + 1):
        try:
            # A local model may need minutes; connecting should still fail fast.
            timeout = httpx.Timeout(config.AI_TIMEOUT_SECONDS, connect=10)
            response = httpx.request(method, url, headers=headers, json=payload, timeout=timeout)
        except httpx.ConnectError as exc:
            hint = " Is 'ollama serve' running?" if chosen.provider.id == "ollama" else ""
            raise AIError(f"{label} is not reachable at {parts.hostname}.{hint}") from exc
        except httpx.TimeoutException as exc:
            raise AIError(f"{label} did not answer in time. SOC_AI_TIMEOUT raises the limit.") from exc
        except httpx.HTTPError as exc:
            raise AIError(f"The connection to {label} failed ({type(exc).__name__}).") from exc
        if attempt < _RETRIES and response.status_code in (429, 500, 502, 503, 504):
            time.sleep(_retry_delay(response, attempt))
            continue
        break

    if response.status_code == 200:
        try:
            return response.json()
        except ValueError as exc:
            raise AIError(f"{label} sent an unexpected response.") from exc
    if response.status_code in (401, 403):
        raise AIError(f"{label} rejected the API key. Run 'soc-agent keys set {chosen.provider.id}'.")
    if response.status_code == 404:
        raise AIError(f"{label} does not know the model {chosen.model!r}. Run 'soc-agent model {chosen.provider.id}'.")
    if response.status_code == 429:
        raise AIError(f"The rate limit or quota of {label} is reached.")
    raise AIError(f"{label} returned an error ({response.status_code}): {_error_text(response)}")


def _retry_delay(response: httpx.Response, attempt: int) -> float:
    try:
        return max(0.0, min(20.0, float(response.headers.get("retry-after", ""))))
    except ValueError:
        return 1.5 * 2**attempt


def _error_text(response: httpx.Response) -> str:
    try:
        body = response.json()
        error = body[0]["error"] if isinstance(body, list) else body["error"]
        text = error["message"] if isinstance(error, dict) else error
    except (ValueError, KeyError, IndexError, TypeError):
        text = response.text
    return " ".join(str(text).split())[:300]


def start(system: str, tools: list[dict[str, Any]] | None = None) -> Conversation:
    """Begin a conversation with the provider in effect."""
    reason = problem()
    chosen = selection() if reason is None else None
    if chosen is None:
        raise AIError(reason or "No AI provider is set up.")
    kind = ClaudeConversation if chosen.provider.id == "claude" else OpenAIConversation
    return kind(chosen, system, tools)


def list_models(provider_id: str) -> list[str]:
    """Model names the provider offers right now."""
    chosen = selection(provider_id)
    if chosen is None:
        raise AIError("No AI provider is set up.")
    if provider_id == "claude":
        try:
            client = anthropic.Anthropic(api_key=settings.api_key("claude"))
            return [model.id for model in client.models.list(limit=100).data]
        except anthropic.APIError as exc:
            raise AIError(f"Could not list the Claude models ({type(exc).__name__}).") from exc
    body = _call(chosen, "GET", "/models")
    entries = body.get("data") if isinstance(body, dict) else None
    names = [str(e["id"]).removeprefix("models/") for e in entries or [] if isinstance(e, dict) and e.get("id")]
    return sorted(dict.fromkeys(names))
