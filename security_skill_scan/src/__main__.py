"""Allow ``python -m security_skill_scan`` to run the CLI.

This is the standard PEP 338 idiom: a top-level ``__main__.py`` makes the
package executable via ``python -m <package>``. It is intentionally a thin
shim that delegates to :func:`security_skill_scan.cli.main` so that:

* the console-script entry point (generated from ``pyproject.toml``'s
  ``[project.scripts]`` table) and the ``-m`` form share one implementation;
* editing the CLI behaviour only ever touches :mod:`security_skill_scan.cli`.

Usage::

    python -m security_skill_scan skill ./examples/clean_skill
    python -m security_skill_scan package ./my-tool-package
    python -m security_skill_scan skill ./my-skill --fail-on high

The subcommand states the target kind explicitly: ``skill`` runs
:func:`security_skill_scan.scan_skill`, ``package`` runs
:func:`security_skill_scan.scan_package`. Nothing is auto-detected.
"""

from __future__ import annotations

import sys

from security_skill_scan.cli import main

__all__ = ["main"]


if __name__ == "__main__":
    sys.exit(main())
