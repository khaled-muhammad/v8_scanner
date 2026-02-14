"""
OpenAI GPT LLM Provider.

Uses the openai Python SDK.
"""

import json
import logging
import os
from typing import Optional

from src.ai.providers.base import LLMProvider, LLMResponse

logger = logging.getLogger(__name__)


class OpenAIProvider(LLMProvider):
    """OpenAI GPT provider via openai SDK."""

    provider_name = "openai"

    def __init__(self, api_key: Optional[str] = None, model: str = "gpt-4o-mini"):
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self.model_name = model
        self._client = None

    async def is_available(self) -> bool:
        if not self.api_key:
            return False
        try:
            import openai
            self._client = openai.AsyncOpenAI(api_key=self.api_key)
            return True
        except Exception as e:
            logger.debug(f"OpenAI not available: {e}")
            return False

    async def ask(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = 0.3,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        try:
            import openai

            if not self._client:
                self._client = openai.AsyncOpenAI(api_key=self.api_key)

            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt})

            kwargs = {
                "model": self.model_name,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
            if json_mode:
                kwargs["response_format"] = {"type": "json_object"}

            response = await self._client.chat.completions.create(**kwargs)

            text = response.choices[0].message.content or ""
            tokens = response.usage.total_tokens if response.usage else 0

            json_data = None
            if json_mode:
                try:
                    json_data = json.loads(text)
                except json.JSONDecodeError:
                    pass

            return LLMResponse(
                text=text,
                json_data=json_data,
                model=self.model_name,
                provider="openai",
                tokens_used=tokens,
                success=True,
            )

        except Exception as e:
            logger.error(f"OpenAI request failed: {e}")
            return LLMResponse(success=False, error=str(e), provider="openai")

    async def close(self) -> None:
        if self._client:
            await self._client.close()
            self._client = None
