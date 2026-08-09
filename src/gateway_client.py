"""OpenAI-compatible gateway client for the OmniRoute local endpoint.

All chain harnesses call this thin wrapper. It talks to the same
gateway used in title22 to title30; the base URL and API key are
read from environment.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
import urllib.error

BASE = os.environ.get("OPENAI_BASE_URL", "http://localhost:20128/v1").rstrip("/")
KEY = os.environ.get("OPENAI_API_KEY", "")
DEFAULT_TIERS = [
    "agy/gemini-2.5-flash-lite",
    "agy/gemini-2.5-flash",
    "agy/gemini-3.1-flash-lite",
    "agy/gemini-3.5-flash-low",
    "agy/gemini-3.6-flash-low",
    "agy/gemini-3.1-pro-low",
]


def _chat_once(model, messages, temperature, max_tokens, timeout, tools):
    body = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": False,
    }
    if tools is not None:
        body["tools"] = tools
    req = urllib.request.Request(
        f"{BASE}/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {KEY}",
        },
        method="POST",
    )
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return {"_error": str(e), "_latency_s": time.time() - started}
    latency = time.time() - started
    try:
        d = json.loads(raw)
    except json.JSONDecodeError:
        return {"_error": "non-json response", "_raw": raw[:400], "_latency_s": latency}
    d["_latency_s"] = latency
    return d


def chat(model: str, messages: list[dict], temperature: float = 0.0,
         max_tokens: int = 512, timeout: int = 90,
         tools: list[dict] | None = None,
         retries: int = 3) -> dict:
    """Send a non-streaming chat completion. Retries on empty reply
    or gateway error up to `retries` times, since the local gateway
    sometimes returns an instant empty content on transient throttle.
    """
    last = None
    for attempt in range(retries + 1):
        d = _chat_once(model, messages, temperature, max_tokens, timeout, tools)
        last = d
        if "_error" in d:
            time.sleep(1.5 * (attempt + 1))
            continue
        try:
            msg = d["choices"][0]["message"]
            content = msg.get("content") or ""
            has_tool = bool(msg.get("tool_calls"))
        except Exception:
            content, has_tool = "", False
        if content.strip() or has_tool:
            return d
        # Empty text reply, no tool call: retry
        time.sleep(1.0 * (attempt + 1))
    return last or {"_error": "no response after retries"}


def reply_text(d: dict) -> str:
    """Extract assistant reply text from a completion dict, if any."""
    try:
        return (d.get("choices", [{}])[0]
                 .get("message", {})
                 .get("content") or "").strip()
    except Exception:
        return ""


def reply_tool_calls(d: dict) -> list[dict]:
    """Extract tool_calls list from a completion dict if any."""
    try:
        return (d.get("choices", [{}])[0]
                 .get("message", {})
                 .get("tool_calls") or [])
    except Exception:
        return []
