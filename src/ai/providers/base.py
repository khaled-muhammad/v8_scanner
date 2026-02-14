"""
Abstract LLM Provider interface.

All providers (Gemini, OpenAI, Ollama) implement this interface.
"""

import json
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class LLMResponse:
    """Structured response from an LLM provider."""
    text: str = ""
    json_data: Optional[Dict[str, Any]] = None
    model: str = ""
    provider: str = ""
    tokens_used: int = 0
    success: bool = True
    error: Optional[str] = None

    def get_json(self) -> Dict[str, Any]:
        """Extract JSON from response, parsing from text if needed."""
        if self.json_data:
            return self.json_data
        # Try to parse JSON from text
        text = self.text.strip()
        # Strip markdown code fences
        if text.startswith("```"):
            lines = text.split("\n")
            lines = [l for l in lines if not l.strip().startswith("```")]
            text = "\n".join(lines).strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw_text": self.text}


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    provider_name: str = "unknown"

    @abstractmethod
    async def ask(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = 0.3,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """
        Send a prompt to the LLM and get a response.

        Args:
            prompt: The user prompt
            system_prompt: System/context prompt
            temperature: Creativity (0.0 = deterministic, 1.0 = creative)
            max_tokens: Maximum response length
            json_mode: Request structured JSON output

        Returns:
            LLMResponse with text and optional parsed JSON
        """
        ...

    @abstractmethod
    async def is_available(self) -> bool:
        """Check if this provider is configured and reachable."""
        ...

    @abstractmethod
    async def close(self) -> None:
        """Cleanup resources."""
        ...

    async def ask_streaming(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = 0.3,
        max_tokens: int = 4096,
    ) -> AsyncIterator[str]:
        """
        Optional streaming API.

        Default behavior falls back to regular ask() and yields one chunk.
        Providers can override for true token streaming.
        """
        response = await self.ask(
            prompt=prompt,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            json_mode=False,
        )
        if response.success and response.text:
            yield response.text
