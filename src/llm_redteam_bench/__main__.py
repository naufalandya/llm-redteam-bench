"""CLI module entry point (`python -m llm_redteam_bench`)."""

from __future__ import annotations

import sys

from llm_redteam_bench.interfaces.cli import main

if __name__ == "__main__":
    sys.exit(main())
