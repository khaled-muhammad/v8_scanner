"""
Ollama Local LLM Provider.

Uses Ollama's HTTP API -- no extra Python deps needed.
Fully offline, no API keys required.
"""

import json
import logging
import os
from typing import AsyncIterator, Optional

from src.ai.providers.base import LLMProvider, LLMResponse

logger = logging.getLogger(__name__)


class OllamaProvider(LLMProvider):
    """Local Ollama provider via HTTP API."""

    provider_name = "ollama"

    def __init__(
        self,
        model: str = "llama3.1",
        base_url: Optional[str] = None,
    ):
        self.model_name = model
        self.base_url = base_url or os.getenv("OLLAMA_HOST", "http://localhost:11434")
        self._available = None

    async def is_available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            import httpx
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{self.base_url}/api/tags")
                if resp.status_code == 200:
                    tags = resp.json()
                    models = [m.get("name", "") for m in tags.get("models", [])]
                    # Check if our model (or a variant) is available
                    self._available = any(
                        self.model_name in m for m in models
                    ) or len(models) > 0
                    if self._available and not any(self.model_name in m for m in models):
                        # Use first available model if ours isn't pulled
                        if models:
                            self.model_name = models[0].split(":")[0]
                            logger.info(f"Ollama: using available model '{self.model_name}'")
                    return self._available
                self._available = False
                return False
        except Exception as e:
            logger.debug(f"Ollama not available: {e}")
            self._available = False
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
            import httpx

            payload = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": temperature,
                    "num_predict": max_tokens,
                },
            }
            if system_prompt:
                payload["system"] = system_prompt
            if json_mode:
                payload["format"] = "json"

            async with httpx.AsyncClient(timeout=120.0) as client:
                resp = await client.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()

            text = data.get("response", "")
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
                provider="ollama",
                success=True,
            )

        except Exception as e:
            logger.error(f"Ollama request failed: {e}")
            return LLMResponse(success=False, error=str(e), provider="ollama")

    async def ask_streaming(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = 0.3,
        max_tokens: int = 4096,
    ) -> AsyncIterator[str]:
        """
        Stream tokens from Ollama using /api/generate with stream=true.

        Yields text chunks as they are produced by the local model.
        """
        import httpx

        payload = {
            "model": self.model_name,
            "prompt": prompt,
            "stream": True,
            "options": {
                "temperature": temperature,
                "num_predict": max_tokens,
            },
        }
        if system_prompt:
            payload["system"] = system_prompt

        async with httpx.AsyncClient(timeout=120.0) as client:
            async with client.stream(
                "POST",
                f"{self.base_url}/api/generate",
                json=payload,
            ) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    token = data.get("response", "")
                    if token:
                        yield token
                    if data.get("done"):
                        break

    async def close(self) -> None:
        pass  # No persistent connection to clean up
