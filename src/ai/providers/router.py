"""
Multi-Provider Router.

Tries providers in priority order (Gemini -> OpenAI -> Ollama).
Caches which provider works to avoid retrying failed ones.
"""

import logging
from typing import AsyncIterator, Dict, List, Optional

from src.ai.providers.base import LLMProvider, LLMResponse
from src.ai.providers.hackclub import HackClubProvider
from src.ai.providers.gemini import GeminiProvider
from src.ai.providers.openai_provider import OpenAIProvider
from src.ai.providers.ollama import OllamaProvider

logger = logging.getLogger(__name__)


class ProviderRouter:
    """
    Intelligent multi-provider LLM router.

    Tries providers in priority order. Once a provider succeeds,
    it becomes the preferred provider for subsequent requests.
    Falls back to the next provider on failure.
    """

    def __init__(
        self,
        gemini_api_key: Optional[str] = None,
        openai_api_key: Optional[str] = None,
        hackclub_api_key: Optional[str] = None,
        ollama_model: str = "llama3.1",
        preferred_provider: Optional[str] = None,
    ):
        self._providers: Dict[str, LLMProvider] = {
            "hackclub": HackClubProvider(api_key=hackclub_api_key),
            "gemini": GeminiProvider(api_key=gemini_api_key),
            "openai": OpenAIProvider(api_key=openai_api_key),
            "ollama": OllamaProvider(model=ollama_model),
        }
        # HackClub (DeepSeek R1) is now top priority
        self._priority: List[str] = ["hackclub", "gemini", "openai", "ollama"]
        self._preferred: Optional[str] = preferred_provider
        self._failed: set = set()
        self._initialized = False

    async def initialize(self) -> Optional[str]:
        """
        Probe all providers and determine which one to use.
        Returns the name of the active provider, or None if all fail.
        """
        if self._preferred and self._preferred in self._providers:
            provider = self._providers[self._preferred]
            if await provider.is_available():
                logger.info(f"AI Brain: using preferred provider '{self._preferred}'")
                self._initialized = True
                return self._preferred

        for name in self._priority:
            if name in self._failed:
                continue
            provider = self._providers[name]
            try:
                if await provider.is_available():
                    self._preferred = name
                    logger.info(f"AI Brain: provider '{name}' is available")
                    self._initialized = True
                    return name
            except Exception as e:
                logger.debug(f"AI Brain: provider '{name}' failed probe: {e}")
                self._failed.add(name)

        logger.warning("AI Brain: no LLM providers available -- AI features disabled")
        self._initialized = True
        return None

    @property
    def is_available(self) -> bool:
        return self._preferred is not None

    @property
    def active_provider(self) -> Optional[str]:
        return self._preferred

    async def ask(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = 0.3,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """
        Send a prompt to the best available provider.
        Falls back to next provider on failure.
        """
        if not self._initialized:
            await self.initialize()

        # Try preferred provider first
        order = []
        if self._preferred:
            order.append(self._preferred)
        order.extend([p for p in self._priority if p != self._preferred and p not in self._failed])

        for name in order:
            provider = self._providers[name]
            try:
                response = await provider.ask(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    json_mode=json_mode,
                )
                if response.success:
                    if self._preferred != name:
                        logger.info(f"AI Brain: switched to provider '{name}'")
                        self._preferred = name
                    return response
                else:
                    logger.warning(f"AI Brain: '{name}' returned error: {response.error}")
            except Exception as e:
                logger.warning(f"AI Brain: '{name}' raised exception: {e}")
                self._failed.add(name)

        return LLMResponse(
            success=False,
            error="All LLM providers failed",
            provider="none",
        )

    async def close(self) -> None:
        """Cleanup all providers."""
        for provider in self._providers.values():
            try:
                await provider.close()
            except Exception:
                pass

    async def ask_streaming(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: float = 0.3,
        max_tokens: int = 4096,
    ) -> AsyncIterator[str]:
        """
        Stream a response from the active provider when possible.
        Falls back to non-streaming ask() output as a single chunk.
        """
        if not self._initialized:
            await self.initialize()

        if not self._preferred:
            response = await self.ask(
                prompt=prompt,
                system_prompt=system_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
                json_mode=False,
            )
            if response.success and response.text:
                yield response.text
            return

        provider = self._providers[self._preferred]
        try:
            async for chunk in provider.ask_streaming(
                prompt=prompt,
                system_prompt=system_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            ):
                yield chunk
        except Exception as e:
            logger.warning(f"AI Brain: streaming failed on '{self._preferred}': {e}")
            response = await self.ask(
                prompt=prompt,
                system_prompt=system_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
                json_mode=False,
            )
            if response.success and response.text:
                yield response.text
