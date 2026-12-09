"""Default stage implementations for security_skill_scan.

Each stage is implemented in its own module and re-exported here.
The default stages (topological order):

Level 0 — quick source stages (parallel):
- ``RegexCodeStage`` (sync)  — regex pattern matching on code
- ``RegexTxtStage`` (sync)   — regex pattern matching on text
- ``SemgrepStage`` (sync)    — semgrep AST-level matching
- ``LLMDiscoveryCodeStage`` (async) — LLM discovery on code chunks
- ``LLMDiscoveryTextStage`` (async) — LLM discovery on text chunks
- ``LLMTP4Stage`` (async)     — cross-checks discovery against the declaration document
- ``FileIntegrityStage`` (sync) — the coverage gaps (symlink escape, unknown
  extension, nested archive too deep to unpack) — what the content scanners
  could not read

Level 1 — validators (parallel after Level 0):
- ``CodeValidateStage`` (async) — validates regex + semgrep + llm_discovery_code findings
- ``LLMValidateStage`` (async)  — validates llm_tp4 + regex_txt + llm_discovery_text findings

Level 2 — aggregator:
- ``SummaryStage`` (sync) — computes overall risk level
"""

from security_skill_scan.stages.code_validate_stage import CodeValidateStage
from security_skill_scan.stages.file_integrity_stage import FileIntegrityStage
from security_skill_scan.stages.llm_discovery_stage import (
    LLMDiscoveryCodeStage,
    LLMDiscoveryTextStage,
)
from security_skill_scan.stages.llm_tp4_stage import LLMTP4Stage
from security_skill_scan.stages.llm_validate_stage import LLMValidateStage
from security_skill_scan.stages.regex_stage import RegexCodeStage, RegexStage, RegexTxtStage
from security_skill_scan.stages.semgrep_stage import SemgrepStage
from security_skill_scan.stages.summary_stage import SummaryStage

__all__ = [
    "CodeValidateStage",
    "FileIntegrityStage",
    "LLMDiscoveryCodeStage",
    "LLMDiscoveryTextStage",
    "LLMTP4Stage",
    "LLMValidateStage",
    "RegexCodeStage",
    "RegexStage",
    "RegexTxtStage",
    "SemgrepStage",
    "SummaryStage",
]
