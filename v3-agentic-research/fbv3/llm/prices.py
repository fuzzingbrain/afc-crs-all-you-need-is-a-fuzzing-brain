"""What a cloud model costs: LiteLLM's public price table, downloaded before each run that uses one."""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.request

from fbv3.common import constants
from fbv3.common.files import atomic_text, data_dir

logger = logging.getLogger(__name__)

TABLE_URL = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"
INPUT, OUTPUT = "input_cost_per_token", "output_cost_per_token"
CACHE_READ, CACHE_WRITE = "cache_read_input_token_cost", "cache_creation_input_token_cost"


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


def find(prices: dict, model: str, provider: str) -> dict:
    """The entry of ``model`` at ``provider``; empty when the table has no complete price for it."""
    entry = prices.get(model)
    complete = (isinstance(entry, dict) and entry.get("litellm_provider") == provider
                and all(isinstance(entry.get(key), (int, float)) for key in (INPUT, OUTPUT)))
    return entry if complete else {}


def cost(entry: dict, usage: dict) -> float:
    """US dollars of one answer. Input read from or written to the cache is part of ``prompt_tokens``."""
    def count(name: str) -> int:
        value = usage.get(name)
        return value if type(value) is int and value > 0 else 0
    prompt = count("prompt_tokens")
    read = min(prompt, count("cached_tokens"))
    written = min(prompt - read, count("cache_write_tokens"))

    def rate(name: str) -> float:
        chosen, reached = entry.get(name), 0
        for key, value in entry.items():
            tier = re.fullmatch(name + r"_above_(\d+)k_tokens", key)
            if tier and prompt > int(tier[1]) * 1000 > reached:
                chosen, reached = value, int(tier[1]) * 1000
        return chosen if isinstance(chosen, (int, float)) else rate(INPUT)
    return ((prompt - read - written) * rate(INPUT) + read * rate(CACHE_READ) + written * rate(CACHE_WRITE)
            + count("completion_tokens") * rate(OUTPUT))


def describe(entry: dict, date: str) -> str:
    cached = f", ${entry[CACHE_READ] * 1e6:g} when it comes from the cache" if isinstance(entry.get(CACHE_READ), (int, float)) else ""
    return f"${entry[INPUT] * 1e6:g} per million tokens in{cached}, ${entry[OUTPUT] * 1e6:g} out (LiteLLM prices of {date})"
