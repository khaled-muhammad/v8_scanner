"""
Google Gemini LLM Provider.

Uses google-generativeai (already in requirements.txt).
"""

import json
import logging
import os
from typing import Optional

from src.ai.providers.base import LLMProvider, LLMResponse

logger = logging.getLogger(__name__)


class GeminiProvider(LLMProvider):
    """Google Gemini provider via google-generativeai SDK."""

    provider_name = "gemini"

    def __init__(self, api_key: Optional[str] = None, model: str = "gemini-2.0-flash"):
        self.api_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        self.model_name = model
        self._client = None
        self._model = None

    async def is_available(self) -> bool:
        if not self.api_key:
            return False
        try:
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            self._model = genai.GenerativeModel(self.model_name)
            # Quick availability check
            return True
        except Exception as e:
            logger.debug(f"Gemini not available: {e}")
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
            import google.generativeai as genai

            if not self._model:
                genai.configure(api_key=self.api_key)
                gen_config = genai.GenerationConfig(
                    temperature=temperature,
                    max_output_tokens=max_tokens,
                )
                if json_mode:
                    gen_config.response_mime_type = "application/json"
                self._model = genai.GenerativeModel(
                    self.model_name,
                    generation_config=gen_config,
                    system_instruction=system_prompt or None,
                )

            full_prompt = prompt
            if system_prompt and not self._model._system_instruction:
                full_prompt = f"{system_prompt}\n\n{prompt}"

            response = self._model.generate_content(full_prompt)

            text = response.text or ""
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
                provider="gemini",
                success=True,
            )

        except Exception as e:
            logger.error(f"Gemini request failed: {e}")
            return LLMResponse(success=False, error=str(e), provider="gemini")

    async def close(self) -> None:
        self._model = None
