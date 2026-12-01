"""Regression tests for 8 known bugs found in debug runs.

Numbered by audit doc:

Bug 1/2 — ``_ast_extract.py`` lines 580-585: ``ast.unparse(t.object)``
           uses a field that does not exist on ``ast.Attribute`` (the field
           is ``.value``). Any ``self.x = …`` triggers AttributeError and
           the exception escapes ``ast.walk`` because the surrounding
           ``try/except`` only wraps ``ast.unparse(n.value)``.

Bug 4   — ``ast.walk`` exception scope bug (same lines): the inner call
           needs the same protection as the outer one.

Bug 5   — Assign / AugAssign / AnnAssign each only handle ``Name``
           target (plus ``Attribute`` in Assign). Tuple / List / Starred /
           Subscript / AugAssign-on-Attribute / AnnAssign-on-Attribute are
           all silently dropped.

Bug 6   — ``_get_tree_sitter_parser`` only catches ImportError /
           AttributeError, so any TypeError / ValueError / RuntimeError /
           OSError from tree-sitter init bubbles all the way up to
           ``_chunking._add_chunks_for_file`` (no protection there either).

Bug 7   — ``_compress.py:_find_ts_comments`` calls ``parser.parse()``
           without ``try/except``; failures abort ``serialize_code``.

Bug 3   — ``audit/emitter.emit`` packs all kwargs into ``payload`` and
           never promotes ``stage=`` into ``AuditEvent.stage_name``.
           The debug collector (since removed) worked around this by
           reading ``event.payload["stage"]``.

Bug 8   — pyproject pins for tree-sitter / tree-sitter-* must be in one
           family so the runtime ABI matches across grammar packages.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# Ensure src/ is on sys.path for direct invocation outside `pip install -e .`.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC = _REPO_ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.append(str(_SRC))

from security_skill_scan.audit.emitter import (  # noqa: E402
    AuditEmitter,
    reset_scan_context,
    set_scan_context,
)
from security_skill_scan.readers._ast_extract import (  # noqa: E402
    _extract_file_ast,
    _get_tree_sitter_parser,
    _var_flow,
)
from security_skill_scan.readers._compress import _find_ts_comments  # noqa: E402


# ═══════════════════════════════════════════════════════════════════════════════
# Bugs 1 / 2 / 4 — ast.Attribute.object → .value, exception scope
# ═══════════════════════════════════════════════════════════════════════════════


class TestBugAstAttributeFieldName:
    """Bug 1/2 — ast.Attribute has no ``.object`` field.

    Crash signature: ``AttributeError: 'Attribute' object has no attribute
    'object'``. Reproduced by ``self.x = value`` (Assign branch).

    All cases include a read of ``self.x`` so the ``var_flow`` filter
    (``assigned AND used``) keeps the entry; without a read, the name is
    dropped silently per spec.
    """

    @staticmethod
    def test_self_attr_assign_does_not_crash():
        src = (
            "class C:\n"
            "    def m(self):\n"
            "        self.x = 1\n"
            "        print(self.x)\n"
        )
        flow = _var_flow(ast.parse(src))
        assert "self.x" in flow
        assert len(flow["self.x"]["assigned"]) >= 1

    @staticmethod
    def test_self_attr_assign_via_extract_file_ast():
        """End-to-end through the public entry point."""
        src = (
            "class C:\n"
            "    def m(self):\n"
            "        self.x = 1\n"
            "        print(self.x)\n"
        )
        result = _extract_file_ast(Path("t.py"), src)
        assert result is not None
        assert "self.x" in result["var_flow"]

    @staticmethod
    def test_self_attr_assign_recovery():
        """Bug 4 — exception scope. If one attr-target crash happens, the
        remaining nodes in the file must still be processed.
        """
        src = (
            "class C:\n"
            "    def m(self):\n"
            "        self.x = 1\n"        # would crash on old code
            "        good = 2\n"          # should still produce flow entry
            "        print(good, self.x)\n"
        )
        flow = _var_flow(ast.parse(src))
        # Bug 4: pre-fix, ``good`` was missing because ast.walk aborted.
        assert "good" in flow
        assert "self.x" in flow

    @staticmethod
    def test_self_attr_read_does_not_silently_drop():
        """Bug 1/2 also affects the Attribute-use branch (Load context).
        Pre-fix, ``self.x`` reads were swallowed by an ``except Exception``
        so no ``used_at`` was ever recorded.
        """
        src = (
            "class C:\n"
            "    def m(self):\n"
            "        self.x = 1\n"
            "        print(self.x)\n"
        )
        flow = _var_flow(ast.parse(src))
        assert "self.x" in flow
        # The print line should register a use site.
        assert flow["self.x"]["used_at"], "self.x reads should be tracked"


# ═══════════════════════════════════════════════════════════════════════════════
# Bug 5 — narrow target-type coverage
# ═══════════════════════════════════════════════════════════════════════════════


class TestBugAssignmentTargetCoverage:
    """Bug 5 — only Name/Attribute targets handled. Dropped silently:
    Tuple, List, Starred, Subscript, AugAssign-target-Attribute,
    AnnAssign-target-Attribute.
    """

    @staticmethod
    def test_augassign_attr_target():
        src = (
            "class C:\n"
            "    def m(self):\n"
            "        self.acc = 1\n"
            "        self.acc += 1\n"
            "        print(self.acc)\n"
        )
        flow = _var_flow(ast.parse(src))
        assert "self.acc" in flow
        # The += line must produce a second assignment entry.
        assert len(flow["self.acc"]["assigned"]) >= 2

    @staticmethod
    def test_annassign_attr_target():
        src = (
            "class C:\n"
            "    def m(self):\n"
            "        self.typed: int = 1\n"
            "        print(self.typed)\n"
        )
        flow = _var_flow(ast.parse(src))
        assert "self.typed" in flow

    @staticmethod
    def test_subscript_target():
        # Subscript targets are deliberately skipped — no name derived.
        # What we care about is the absence of a crash.
        src = 'mydict = {}\nmydict["key"] = 5\nprint(mydict)\n'
        flow = _var_flow(ast.parse(src))
        assert "mydict" in flow

    @staticmethod
    def test_starred_target():
        src = "first_part, *rest_part = [1, 2, 3]\nprint(rest_part)\n"
        flow = _var_flow(ast.parse(src))
        assert "rest_part" in flow
        assert "first_part" in flow

    @staticmethod
    def test_tuple_target():
        # Use multi-char names so the ``len(name) > 1`` filter keeps them.
        src = "alpha_v, beta_v = 1, 2\nprint(beta_v)\n"
        flow = _var_flow(ast.parse(src))
        assert "alpha_v" in flow
        assert "beta_v" in flow


# ═══════════════════════════════════════════════════════════════════════════════
# Bug 6 — _get_tree_sitter_parser exception scope too narrow
# ═══════════════════════════════════════════════════════════════════════════════


class TestBugTreeSitterParserExceptions:
    """Bug 6 — exceptions other than ImportError/AttributeError must NOT
    crash the caller. Instead, the parser init must return ``None`` and
    the rest of the pipeline falls back to regex.
    """

    @staticmethod
    @pytest.mark.parametrize(
        "exc",
        [TypeError("bad Language()"), ValueError("bad arg"),
         RuntimeError("pycapsule"), OSError("dlopen fail")],
    )
    def test_non_import_error_during_init_returns_none(exc):
        """If the underlying ``Language(...)`` or ``Parser(...)`` raises any
        non-ImportError, ``_get_tree_sitter_parser`` should swallow it and
        return None (fallback path).
        """
        with patch(
            "security_skill_scan.readers._ast_extract.Language",
            side_effect=exc,
        ):
            assert _get_tree_sitter_parser(".js") is None
            assert _get_tree_sitter_parser(".ts") is None
            assert _get_tree_sitter_parser(".tsx") is None
            assert _get_tree_sitter_parser(".sh") is None


# ═══════════════════════════════════════════════════════════════════════════════
# Bug 7 — _find_ts_comments unprotected parse()
# ═══════════════════════════════════════════════════════════════════════════════


class TestBugTreeSitterParseFailure:
    """Bug 7 — ``parser.parse()`` may raise on pathological inputs. The
    helper must return ``[]`` and let the regex path take over.
    """

    @staticmethod
    def test_parse_exception_returns_empty():
        with patch(
            "security_skill_scan.readers._ast_extract._get_tree_sitter_parser",
            return_value=object(),  # any non-None sentinel
        ):
            with patch.object(
                sys.modules["security_skill_scan.readers._compress"],
                "_get_tree_sitter_parser",
                return_value=_FakeParser(),
            ):
                # _FakeParser.parse raises → _find_ts_comments must swallow.
                comments = _find_ts_comments(".js", "anything goes here")
        assert comments == []


class _FakeParser:
    @staticmethod
    def parse(_src: bytes):
        raise RuntimeError("simulated parser failure")


# ═══════════════════════════════════════════════════════════════════════════════
# Bug 3 — AuditEmitter must populate AuditEvent.stage_name from kwargs
# ═══════════════════════════════════════════════════════════════════════════════


class TestBugEmitterStageName:
    """Bug 3 — ``emit(event_type, **payload)`` must extract ``stage=`` from
    the kwargs and set it on ``AuditEvent.stage_name``.
    """

    # pylint: disable=attribute-defined-outside-init
    def setup_method(self):
        # Use scan context so per-call assertions are deterministic.
        self._scan_tokens = set_scan_context("scan-x", "hash-y")
        self._emitter = AuditEmitter()

    def teardown_method(self):
        reset_scan_context(self._scan_tokens)

    def test_stage_kwarg_promoted_to_event(self):
        self._emitter.emit("stage_started", stage="regex_code", level=0)
        events = self._emitter.history()
        assert len(events) == 1
        event = events[0]
        assert event.stage_name == "regex_code"
        # ``stage`` should NOT also linger in payload (avoids double-source).
        assert "stage" not in event.payload

    def test_no_stage_kwarg_leaves_none(self):
        self._emitter.emit("scan_started", skill_dir="/tmp/sk")
        events = self._emitter.history()
        assert events[0].stage_name is None

    def test_non_stage_kwargs_stay_in_payload(self):
        self._emitter.emit("finding_emitted", stage="regex_code", finding_id="f-1")
        events = self._emitter.history()
        event = events[0]
        assert event.stage_name == "regex_code"
        assert event.payload.get("finding_id") == "f-1"


# ═══════════════════════════════════════════════════════════════════════════════
# Bug 8 — pyproject.toml pins must be in one tree-sitter family
# ═══════════════════════════════════════════════════════════════════════════════


class TestBugPyprojectPins:
    """Bug 8 — Spec test. The pin expression for each tree-sitter package
    must constrain to the same major.minor family (>=0.25,<0.26) so ABI
    cross-version mismatches don't enter the installed env via ``pip
    install -e .``.
    """

    @staticmethod
    def test_tree_sitter_pins_are_in_one_family():
        pyproject = _REPO_ROOT / "pyproject.toml"
        assert pyproject.exists()
        text = pyproject.read_text()

        # Find every dep pin referencing tree-sitter or tree_sitter.
        import re

        pin_re = re.compile(
            r'"([\w-]*tree[\w-]*[>=<!\s\.,0-9]+)"',
            re.IGNORECASE,
        )
        pins = pin_re.findall(text)
        # Expect at least 4 (core + 3 grammars).
        assert len(pins) >= 4, f"unexpected pins: {pins!r}"

        # Main tree-sitter family must be 0.25.x.
        # tree-sitter-typescript has no 0.25.x release (latest is 0.23.x)
        # so it is exempt from the exact family check.
        family_pins = [p for p in pins if "typescript" not in p.lower()]
        bad = [p for p in family_pins if "<0.26.0" not in p or ">=0.25.0" not in p]
        assert not bad, (
            f"tree-sitter pins drifted out of 0.25.x family — fix to keep ABI aligned: {bad}"
        )

        # tree-sitter-typescript must be in its own available range.
        ts_pins = [p for p in pins if "typescript" in p.lower()]
        for p in ts_pins:
            assert "<0.24.0" in p and ">=0.23.0" in p, (
                f"tree-sitter-typescript pin should be 0.23.x (latest available): {p}"
            )
