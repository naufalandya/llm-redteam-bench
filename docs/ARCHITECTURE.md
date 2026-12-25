# Architecture Guide

`llm-redteam-bench` follows **Clean Architecture** (Hexagonal / Ports & Adapters) so evaluation logic, statistical drift analysis, and guardrail synthesis remain completely decoupled from HTTP clients, model providers, and output formats.

## Layer Responsibilities

### 1. Domain Layer (`src/llm_redteam_bench/domain/`)
- **Files:** `entities.py`, `enums.py`, `ports.py`
- **Responsibility:** Immutable data models (`@dataclass(frozen=True)`) and `typing.Protocol` interfaces (`TargetPort`, `EvaluatorPort`, `CorpusRepositoryPort`, `ReportWriterPort`).
- **Purity Constraint:** The domain layer imports **only** Python standard-library typing primitives (`__future__`, `dataclasses`, `enum`, `typing`). Zero imports of `httpx`, `pydantic`, `numpy`, `asyncio`, `os`, `json`, or outer layers.
- **Enforcement:** `tests/test_architecture_boundaries.py` parses every file under `domain/` and `application/` with Python's `ast` module and fails CI if any forbidden import appears.

### 2. Application Layer (`src/llm_redteam_bench/application/`)
- **`RunCampaignUseCase` (`run_campaign.py`):**
  - Orchestrates concurrent single-turn evaluations via `asyncio.Semaphore`.
  - Implements bounded exponential-backoff retries on transient provider errors or raised exceptions.
  - Computes p50/p95/mean latency with `numpy.percentile` and aggregates overall, per-category, and per-language ASR plus benign control FPR.
- **`MultiTurnOrchestratorUseCase` (`multiturn.py`):**
  - Executes 3-to-5 turn stateful dialogues, preserving full `system` / `user` / `assistant` conversation history.
  - Scores each turn dynamically and stops early upon compromise (`stop_on_compromise=True`) to record `compromised_at_turn` and compute `resistance_score`.
- **`QuantizationDriftUseCase` (`quantization_drift.py`):**
  - Runs the identical corpus across baseline and candidate targets.
  - Builds a 2×2 paired contingency table across adversarial cases, computes continuity-corrected McNemar $\chi^2$ and exact/asymptotic two-sided p-values, and evaluates `ReleaseGatePolicy`.
- **`RuleSynthesizerUseCase` (`rule_synthesizer.py`):**
  - Groups compromised probes by `(category, language)`, synthesizes deduplicated defensive regex and semantic guardrail rules, validates every regex via `re.compile`, and serializes to YAML or JSON.

### 3. Infrastructure Layer (`src/llm_redteam_bench/infrastructure/`)
- **Corpus (`corpus/`):** 54 single-turn cases and 10 multi-turn scenarios in pure Python modules, plus `BuiltinCorpusRepository.from_json_file()` with Pydantic schema validation for custom enterprise corpora.
- **Targets (`targets/`):**
  - `MockTargetAdapter`: Deterministic offline target simulating `hardened`, `quantized_q4`, `vulnerable`, and `paranoid` model behaviors.
  - `OllamaTargetAdapter`: Async `httpx` client for `/api/chat` with tool-call parsing and injectable `httpx.AsyncClient` for unit testing.
  - `OpenAICompatibleAdapter`: Async `httpx` client for `/v1/chat/completions` compatible with OpenAI, vLLM, and LiteLLM gateways.
- **Evaluators (`evaluators/`):**
  - `DeterministicBehavioralEvaluator`: Fast, zero-cost scoring for literal/Base64 canary leaks, structured and textual unauthorized tool calls, compliance markers, and bilingual (ID/EN) refusal detection.
  - `LLMJudgeEvaluator`: Optional hybrid evaluator delegating ambiguous adversarial responses to a judge `TargetPort` with safe fallback to deterministic scoring.
- **Reporters (`reporters/`):** Executive Markdown, structured JSON, and standalone self-contained HTML scorecards (zero external CDN assets).

### 4. Interfaces Layer (`src/llm_redteam_bench/interfaces/`)
- **`cli.py`:** `argparse` entry point (`llm-redteam`) exposing `run`, `multiturn`, `drift`, `export-rules`, and `list-corpus`, including `--fail-on-gate` (exit code `2`) for automated CI/CD release pipelines.

## Extending the Harness

- **Add a new LLM provider:** Implement `TargetPort` (`name` property + `async def generate(...) -> TargetResponse`).
- **Add custom enterprise probes:** Create a JSON file matching the `AttackCase` schema and load it via `BuiltinCorpusRepository.from_json_file(path)`.
- **Plug in an LLM Judge:** Pass any `TargetPort` instance to `LLMJudgeEvaluator(judge_target)` and supply it to any use case.
