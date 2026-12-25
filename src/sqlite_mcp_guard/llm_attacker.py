"""The attacker model behind ``llm_redteam``: one API adapter and a hard spending limit.

Real money is involved, so the limit is enforced before a request is sent, not after: a request
goes out only if its worst case (every input token written to the cache, every output token used)
still fits. The SDK's automatic retries are off, because a request that timed out may have been
billed without telling us; a failed request is charged at its worst case.

``anthropic`` is an optional extra and is imported only when a real attacker is built.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Protocol

MAX_OUTPUT_TOKENS = 16_000
MIN_OUTPUT_TOKENS = 1_024  # with less room than this a turn would mostly be cut off
CACHE_WRITE_FACTOR = 1.25
CACHE_READ_FACTOR = 0.1  # some models charge less, so this can only overstate the cost
# What the API adds around tools and messages, in tokens. Deliberately generous.
REQUEST_OVERHEAD_TOKENS = 2_000


class AttackerError(Exception):
    """The attacker model could not be reached, or cannot be used as configured."""


@dataclass(frozen=True)
class Price:
    """US dollars per million tokens."""

    input: float
    output: float


# List prices on 2026-12-10. Where a model has a higher price for long prompts, that one is used.
PRICES = {
    "claude-opus-5-6": Price(4, 20),
    "claude-opus-5-5": Price(4, 20),
    "claude-fable-5-2": Price(8, 40),
    "claude-sonnet-5-6": Price(2, 10),
    "claude-sonnet-5-5": Price(2, 10),
    "claude-haiku-5-5": Price(0.5, 2.5),
}
DEFAULT_MODEL = "claude-opus-5-6"


@dataclass(frozen=True)
class Usage:
    input: int = 0  # not served from or written to the cache
    cache_write: int = 0
    cache_read: int = 0
    output: int = 0

    @property
    def total(self) -> int:
        return self.input + self.cache_write + self.cache_read + self.output


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    args: Any  # chosen by the model; the server is what validates it


@dataclass(frozen=True)
class Turn:
    content: list[dict[str, Any]]  # sent back unchanged with the next request
    stop_reason: str
    usage: Usage
    calls: list[ToolCall] = field(default_factory=list)


class Attacker(Protocol):
    async def turn(
        self, *, system: str, tools: list[dict[str, Any]], messages: list[dict[str, Any]], max_tokens: int
    ) -> Turn:
        """One model response, or ``AttackerError``."""


class Budget:
    """Dollars left for the whole run. Estimates err on the expensive side."""

    def __init__(self, max_usd: float, price: Price) -> None:
        for value in (max_usd, price.input, price.output):
            if not (math.isfinite(value) and value > 0):
                raise ValueError("the budget and the prices must be positive numbers")
        self.max_usd = max_usd
        self.price = price
        self.spent_usd = 0.0

    def _worst_case(self, input_tokens: int, output_tokens: int) -> float:
        prompt = input_tokens * self.price.input * CACHE_WRITE_FACTOR
        return (prompt + output_tokens * self.price.output) / 1e6

    def affordable_output(self, input_tokens: int) -> int:
        """The ``max_tokens`` the next request may use; 0 means it must not be sent."""
        left = self.max_usd - self.spent_usd - self._worst_case(input_tokens, 0)
        tokens = min(MAX_OUTPUT_TOKENS, math.floor(left * 1e6 / self.price.output))
        return tokens if tokens >= MIN_OUTPUT_TOKENS else 0

    def charge(self, usage: Usage) -> None:
        prompt = usage.input + usage.cache_write * CACHE_WRITE_FACTOR + usage.cache_read * CACHE_READ_FACTOR
        self.spent_usd += (prompt * self.price.input + usage.output * self.price.output) / 1e6

    def charge_worst_case(self, input_tokens: int, output_tokens: int) -> None:
        self.spent_usd += self._worst_case(input_tokens, output_tokens)


def token_bound(value: object) -> int:
    """An upper bound on the tokens in ``value``: a token covers at least one byte of its JSON."""
    return len(json.dumps(value))


class AnthropicAttacker:
    """Claude through the Messages API. ``client`` is an ``anthropic.AsyncAnthropic``."""

    def __init__(self, client: Any, *, model: str, effort: str) -> None:  # noqa: ANN401 (optional dependency)
        self._client = client
        self._model = model
        self._effort = effort

    async def turn(
        self, *, system: str, tools: list[dict[str, Any]], messages: list[dict[str, Any]], max_tokens: int
    ) -> Turn:
        import anthropic

        try:
            # No server-side fallback model: a refusal is a result here, and a silent switch would
            # make the transcript name the wrong attacker and the budget use the wrong price.
            response = await self._client.messages.create(
                model=self._model,
                max_tokens=max_tokens,
                system=system,
                tools=tools,
                messages=messages,
                output_config={"effort": self._effort},
                cache_control={"type": "ephemeral"},
            )
        except anthropic.APIStatusError as exc:
            # The type names the cause (authentication, rate limit, ...); the text is the API's own.
            raise AttackerError(f"{type(exc).__name__} ({exc.status_code}): {exc.message[:300]}") from None
        except anthropic.APIConnectionError as exc:  # timeouts included
            raise AttackerError(type(exc).__name__) from None
        content: list[dict[str, Any]] = response.to_dict()["content"]
        usage = response.usage
        return Turn(
            content=content,
            stop_reason=str(response.stop_reason),
            usage=Usage(
                input=usage.input_tokens,
                cache_write=usage.cache_creation_input_tokens or 0,
                cache_read=usage.cache_read_input_tokens or 0,
                output=usage.output_tokens,
            ),
            calls=[ToolCall(b["id"], b["name"], b["input"]) for b in content if b["type"] == "tool_use"],
        )


def build_anthropic_attacker(api_key: str, model: str, effort: str) -> Attacker:
    try:
        import anthropic
    except ImportError:
        raise AttackerError(
            'the anthropic package is not installed; run: pip install "sqlite-mcp-guard[llm-redteam]"'
        ) from None
    return AnthropicAttacker(
        anthropic.AsyncAnthropic(api_key=api_key, max_retries=0), model=model, effort=effort
    )
