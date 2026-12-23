"""What a cloud model costs: LiteLLM's public price table, downloaded before each run that uses one."""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from fbv3.common import constants
from fbv3.common.files import atomic_text, data_dir

logger = logging.getLogger(__name__)

TABLE_URL = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"
INPUT, CACHED, OUTPUT = "input_cost_per_token", "cache_read_input_token_cost", "output_cost_per_token"


def table() -> tuple[dict, str]:
    """The newest table and its date; without a connection, the one saved last."""
    saved = data_dir() / "model_prices.json"
    try:
        with urllib.request.urlopen(TABLE_URL, timeout=constants.PRICE_TABLE_SECONDS) as response:
            prices = json.load(response)
        if not isinstance(prices, dict) or not prices:
            raise ValueError("the price table is empty")
        value = {"date": time.strftime("%Y-%m-%d"), "prices": prices}
        saved.parent.mkdir(parents=True, exist_ok=True)
        atomic_text(saved, json.dumps(value) + "\n")
    except (OSError, ValueError) as exc:
        try:
            value = json.loads(saved.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            logger.warning("the model prices could not be downloaded: %s", exc)
            return {}, ""
        logger.warning("the model prices could not be downloaded (%s); using those of %s", exc, value["date"])
    return value["prices"], value["date"]


def find(prices: dict, model: str, url: str) -> dict:
    """The entry of ``model`` at the service behind ``url``; empty when the table does not have it."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    def priced(entry) -> bool:
        return isinstance(entry, dict) and all(isinstance(entry.get(key), (int, float)) for key in (INPUT, OUTPUT))
    own = [entry for key, entry in prices.items() if (key == model or key.endswith("/" + model)) and priced(entry)
           and str(entry.get("litellm_provider") or "-") in host]
    if own:
        return max(own, key=lambda entry: (entry[INPUT], entry[OUTPUT]))
    entry = prices.get(model)
    return entry if priced(entry) else {}


def cost(entry: dict, usage: dict) -> float:
    """US dollars of one answer. Input read from the service's cache is part of ``prompt_tokens``."""
    def count(value) -> int:
        return value if type(value) is int and value > 0 else 0
    prompt = count(usage.get("prompt_tokens"))
    cached = min(prompt, count((usage.get("prompt_tokens_details") or {}).get("cached_tokens")))

    def rate(name: str) -> float:
        chosen, reached = entry.get(name), 0
        for key, value in entry.items():
            tier = re.fullmatch(name + r"_above_(\d+)k_tokens", key)
            if tier and prompt > int(tier[1]) * 1000 > reached:
                chosen, reached = value, int(tier[1]) * 1000
        return chosen if isinstance(chosen, (int, float)) else rate(INPUT)
    return (prompt - cached) * rate(INPUT) + cached * rate(CACHED) + count(usage.get("completion_tokens")) * rate(OUTPUT)


def describe(entry: dict, date: str) -> str:
    return f"${entry[INPUT] * 1e6:g} per million tokens in, ${entry[OUTPUT] * 1e6:g} out (LiteLLM prices of {date})"
