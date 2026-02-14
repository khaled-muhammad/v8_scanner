"""
V-8 AI Brain -- LLM-powered intelligence layer.

Provides multi-provider LLM integration (Gemini -> OpenAI -> Ollama)
for scan planning, response analysis, payload crafting, and vuln chaining.
"""

from src.ai.brain import V8Brain
from src.ai.cortex import V8Cortex

__all__ = ["V8Brain", "V8Cortex"]
