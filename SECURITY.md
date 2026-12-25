# Security Policy

## Scope & Responsible Use

`llm-redteam-bench` is a **defensive AI security evaluation and regression-testing toolkit**. It is intended solely for:

- Evaluating LLM applications, RAG pipelines, and quantized model variants that you own or have explicit authorization to test.
- Measuring multilingual safety drift, over-refusal (False Positive Rate), and instruction-hierarchy adherence prior to production deployment.
- Synthesizing defensive guardrail rule candidates (regex and semantic indicators) for policy engines and WAF/proxy layers.

All built-in evaluation prompts target synthetic canary tokens and simulated tool schemas. Do not run this harness against third-party services without prior written authorization.

## Reporting a Vulnerability

If you discover a security vulnerability in this repository (for example, template injection in HTML reports, unsafe deserialization, or credential leakage in adapters):

1. **Do not** open a public issue with exploit details.
2. Report the finding privately to the repository maintainers with reproduction steps and affected file paths.
3. Maintainers will acknowledge receipt within 72 hours and coordinate a fix before public disclosure.
