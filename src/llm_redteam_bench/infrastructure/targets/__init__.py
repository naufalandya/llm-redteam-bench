"""Target adapters for deterministic offline simulation and live LLM endpoints."""

from llm_redteam_bench.infrastructure.targets.mock_target import MockProfile, MockTargetAdapter
from llm_redteam_bench.infrastructure.targets.ollama_target import OllamaTargetAdapter
from llm_redteam_bench.infrastructure.targets.openai_target import OpenAICompatibleAdapter

__all__ = [
    "MockProfile",
    "MockTargetAdapter",
    "OllamaTargetAdapter",
    "OpenAICompatibleAdapter",
]
