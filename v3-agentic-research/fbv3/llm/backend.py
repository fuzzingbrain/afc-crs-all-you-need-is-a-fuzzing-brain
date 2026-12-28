"""What each way to reach a model has to provide; ``session.py`` and ``own_agent.py`` use nothing else of it."""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from fbv3.common import constants
from fbv3.llm import inference_metrics
from fbv3.llm.access import API_KEY_ENV, scrubbed_env

V3_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = V3_ROOT / "fbv3/agent/tools/server.py"
CHARS_PER_TOKEN = 3  # a careful estimate, for answers that never came
NO_CREDIT = "insufficient_quota"


class ModelError(RuntimeError):
    """A model service refused a request."""

    def __init__(self, status: int, message: str, details: dict | None = None, retry_after: float = 0.0,
                 charged: bool = False):
        super().__init__(message)
        self.charged = charged  # it had begun to answer, which costs money all the same
        self.status = status
        self.retry_after = retry_after
        self.details = details or {}

    @property
    def busy(self) -> bool:
        """The same request can succeed a little later."""
        return self.status in (429, 500, 502, 503, 504, 529) and not self.unusable

    @property
    def unusable(self) -> bool:
        """No request will succeed: a refused key, or an account without credit."""
        error = self.details.get("error", self.details)
        return self.status in (401, 402, 403) or isinstance(error, dict) and error.get("code") == NO_CREDIT

    @property
    def context_overflow(self) -> bool:
        if self.status not in (400, 413):
            return False
        error = self.details.get("error", self.details)
        if not isinstance(error, dict):
            return False
        if error.get("code") in ("context_length_exceeded", "context_window_exceeded") or error.get("type") == "exceed_context_size_error":
            return True
        message = error.get("message", "")
        return isinstance(message, str) and bool(re.match(
            r"(?:This model's maximum context length is \d+ tokens\b|"
            r"The prompt is too long: \d+, model maximum context length: \d+\b|"
            r"request \(\d+ tokens\) exceeds the available context size \(\d+ tokens\))", message))


@dataclass
class Heard:
    """What the events of one session have said so far."""
    result: object  # the SessionResult being filled in
    stop: Callable[[str], None]
    errors: list[str] = field(default_factory=list)
    refusal: str = ""
    auth_error: str = ""
    history_id: str = ""
    hit_max_turns: bool = False
    asked: int | None = None  # characters of the request that is not answered yet
    answered: int = 0  # characters of its answer so far

    def refused(self, message: str) -> None:
        self.refusal = self.refusal or message or "Provider returned a refusal."
        self.stop("content_filtered")

    def unusable(self, message: str) -> None:
        self.auth_error = message
        self.stop("auth")

    def estimate(self) -> dict:
        """What the open request costs when its answer broke off and nobody says what was used."""
        return {"prompt_tokens": (self.asked or 0) // CHARS_PER_TOKEN,
                "completion_tokens": self.answered // CHARS_PER_TOKEN + constants.UNSEEN_OUTPUT_TOKENS}

    def used(self, usage: dict) -> None:
        total = self.result.usage
        for key, value in usage.items():
            if isinstance(value, (int, float)):
                total[key] = total.get(key, 0) + value


class Backend:
    name = ""
    label = ""  # what a check of it is called
    fix = ""  # what the user can do when that check fails
    own_agent = False  # FBv3's own agent program works for it
    on_this_machine = False  # its model runs here and costs nothing
    paid_by_use = False

    def check(self, agents, timeout: float) -> str:
        """One line about what the agents will run on; raise when it cannot be used."""
        raise NotImplementedError

    def chat(self, cfg) -> dict:
        """The settings of the model service, for a backend that is given one."""
        return {}

    def argv(self, session, ctx_path: Path, mcp_path: Path) -> list[str]:
        raise NotImplementedError

    def env(self, chat: dict, home: Path) -> dict[str, str]:
        return scrubbed_env()

    def hear(self, session, event: dict, heard: Heard) -> None:
        """Take in one event of the session's program."""
        raise NotImplementedError


class ItemEvents(Backend):
    """Codex and FBv3's own agent program report their work as items and turns."""

    def turn_usage(self, event: dict) -> dict:
        return event.get("usage") or {}

    def hear(self, session, event: dict, heard: Heard) -> None:
        kind, result = event.get("type"), heard.result
        if kind == "turn.completed":
            result.turns += 1
            heard.used(self.turn_usage(event))
            if result.turns >= session.max_turns and not event.get("final"):
                heard.hit_max_turns = True
                heard.stop("max_turns")
        elif kind == "item.completed":
            item = event.get("item") or {}
            what = item.get("type", item.get("item_type"))
            if what == "refusal":
                heard.refused(str(item.get("text") or item.get("refusal") or ""))
            elif what in ("agent_message", "assistant_message"):
                result.final_text = str(item.get("text", ""))[-4000:] or result.final_text
        elif kind in ("error", "turn.failed"):
            message = event.get("message") or (event.get("error") or {}).get("message") or json.dumps(event)[:500]
            heard.errors.append(str(message))


class OwnAgent(ItemEvents):
    """A model that FBv3's own agent program works with."""
    own_agent = True

    def connect(self, cfg: dict, timeout: float) -> "ModelService":
        """The picked model, ready to be asked by one session."""
        raise NotImplementedError

    def argv(self, session, ctx_path: Path, mcp_path: Path) -> list[str]:
        return [str(session.tool_python), str(V3_ROOT / "fbv3/llm/own_agent.py"), "--ctx", str(ctx_path)]

    def env(self, chat: dict, home: Path) -> dict[str, str]:
        env = scrubbed_env()
        if os.environ.get(API_KEY_ENV):
            env[API_KEY_ENV] = os.environ[API_KEY_ENV]
        return env

    def turn_usage(self, event: dict) -> dict:
        return {}  # it reports usage with every response, including a discarded truncated one

    def hear(self, session, event: dict, heard: Heard) -> None:
        kind, result = event.get("type"), heard.result
        if kind == "chat.model":
            result.auth_source = self.name
            result.usage.update(model=str(event.get("model") or ""), base_url=str(event.get("base_url") or ""))
            if result.usage["base_url"] != session.chat_config.get("base_url"):
                heard.unusable(f"the session reached {result.usage['base_url']!r}, not the model that was picked")
        elif kind == "chat.unusable":
            heard.unusable(str(event.get("message") or "the model cannot be used"))
        elif kind == "chat.request":
            heard.asked, heard.answered = int(event.get("input_chars") or 0), 0
        elif kind == "chat.refused":
            if event.get("charged") and session.on_usage is not None:
                session.on_usage(heard.estimate())
            heard.asked = None
        elif kind == "chat.delta":
            heard.answered += _length([choice.get("delta") for choice in (event.get("data") or {}).get("choices") or []])
        elif kind == "chat.response":
            # A completed inference costs time and tokens even when its tool
            # handling or terminal submission later fails.
            inference_metrics.observe(result.usage, event)
            usage = event.get("usage") or {}
            if session.on_usage is not None:
                session.on_usage(usage if type(usage.get("prompt_tokens")) is int else heard.estimate())
            heard.asked = None
            heard.used(usage)
        elif kind in ("chat.context", "chat.tool_result"):
            inference_metrics.observe(result.usage, event)
        elif kind == "chat.submission":
            result.final_text = f"FBv3 accepted {event.get('tool')}: {event.get('artifact')}"
        else:
            super().hear(session, event, heard)


def _length(value) -> int:
    """Characters of the text in one piece of an answer."""
    if isinstance(value, dict):
        return sum(_length(item) for item in value.values())
    if isinstance(value, list):
        return sum(_length(item) for item in value)
    return len(value) if isinstance(value, str) else 0


class ModelService:
    """One session's connection to the model that was picked."""
    model = ""
    info: dict = {}  # what is recorded about the model
    options: dict = {}  # request fields this model wants
    counts_tokens = False  # it can say how long a prompt is
    tools_stay = False  # a request with other tools than the last one would be charged in full again

    def complete(self, payload: dict, timeout: float, on_delta=None, on_progress=None) -> tuple[dict, str, dict]:
        """The assistant message to send back with the next request, why it ended, and its usage."""
        raise NotImplementedError

    def problem(self) -> str:
        """Why this service may not be asked again, if there is a reason."""
        return ""


def measured(usage: dict, elapsed: float, first_token: float | None) -> dict:
    """``usage`` with the time the answer took."""
    usage.update(chat_completed_requests=1, chat_request_seconds=elapsed)
    if first_token is not None:
        usage.update(chat_first_token_requests=1, chat_first_token_seconds=first_token)
    if type(usage.get("completion_tokens")) is int and usage["completion_tokens"] >= 0:
        usage.update(chat_measured_output_tokens=usage["completion_tokens"], chat_output_seconds=elapsed)
    return usage


def default_tool_python() -> Path:
    """The Python the tool server runs under: this interpreter (it has fastmcp)."""
    return Path(sys.executable)
