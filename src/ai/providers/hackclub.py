"""
Hack Club AI Proxy — OpenAI-compatible LLM Provider.

Uses the Hack Club AI proxy (https://ai.hackclub.com/proxy/v1)
which routes to DeepSeek R1 and other models.

Env var: HACKCLUB_API_KEY
"""

import json
import logging
import os
from typing import Optional

from src.ai.providers.base import LLMProvider, LLMResponse

logger = logging.getLogger(__name__)

HACKCLUB_BASE_URL = "https://ai.hackclub.com/proxy/v1"
HACKCLUB_DEFAULT_MODEL = "deepseek/deepseek-r1-0528"


class HackClubProvider(LLMProvider):
    """Hack Club AI proxy provider (OpenAI-compatible)."""

    provider_name = "hackclub"

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = HACKCLUB_DEFAULT_MODEL,
        base_url: str = HACKCLUB_BASE_URL,
    ):
        self.api_key = api_key or os.getenv("HACKCLUB_API_KEY")
        self.model_name = model
        self.base_url = base_url
        self._client = None

    async def is_available(self) -> bool:
        if not self.api_key:
            return False
        try:
            import openai
            self._client = openai.AsyncOpenAI(
                api_key=self.api_key,
                base_url=self.base_url,
            )
            # Quick health check — a tiny prompt to verify connectivity
            resp = await self._client.chat.completions.create(
                model=self.model_name,
                messages=[{"role": "user", "content": "ping"}],
                max_tokens=5,
            )
            return bool(resp.choices)
        except Exception as e:
            logger.debug(f"HackClub AI not available: {e}")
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
                self._client = openai.AsyncOpenAI(
                    api_key=self.api_key,
                    base_url=self.base_url,
                )

            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})

            # DeepSeek R1 doesn't support response_format, so embed JSON
            # instruction in the prompt when json_mode is requested.
            user_content = prompt
            if json_mode:
                user_content += "\n\nIMPORTANT: Respond with valid JSON only. No markdown, no explanation outside the JSON."

            messages.append({"role": "user", "content": user_content})

            kwargs = {
                "model": self.model_name,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
            # NOTE: Not sending response_format — DeepSeek R1 doesn't support it

            response = await self._client.chat.completions.create(**kwargs)

            text = response.choices[0].message.content or ""
            tokens = response.usage.total_tokens if response.usage else 0

            # Strip <think>...</think> reasoning tags if present (DeepSeek R1 quirk)
            clean_text = text
            if "<think>" in clean_text:
                import re
                clean_text = re.sub(r"<think>.*?</think>", "", clean_text, flags=re.DOTALL).strip()

            json_data = None
            if json_mode:
                try:
                    # Try to extract JSON from the clean text
                    extract = clean_text.strip()
                    if extract.startswith("```"):
                        lines = extract.split("\n")
                        lines = [l for l in lines if not l.strip().startswith("```")]
                        extract = "\n".join(lines).strip()
                    json_data = json.loads(extract)
                except json.JSONDecodeError:
                    pass

            return LLMResponse(
                text=clean_text,
                json_data=json_data,
                model=self.model_name,
                provider="hackclub",
                tokens_used=tokens,
                success=True,
            )

        except Exception as e:
            logger.error(f"HackClub AI request failed: {e}")
            return LLMResponse(success=False, error=str(e), provider="hackclub")

    async def close(self) -> None:
        if self._client:
            await self._client.close()
            self._client = None
