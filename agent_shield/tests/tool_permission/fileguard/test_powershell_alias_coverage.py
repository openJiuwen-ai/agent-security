# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""PowerShell aliases must be registered in every command table that lists their cmdlet.

`PATH_AWARE_COMMANDS` decides whether a command's operands are extracted as paths at
all; `WRITE_CMDS` decides the axis. A cmdlet that is registered while one of its
aliases is not silently drops that alias' file accesses, so the protection is keyed on
spelling instead of behaviour.
"""

import pytest

from agent_shield.tool_permission.fileguard import command_sets as sets
from agent_shield.tool_permission.fileguard import path_extract as paths

# name -> aliases, from the PowerShell alias list. Only names that this module already
# treats as path-aware are checked.
PS_ALIASES = {
    "add-content": ("ac",),
    "clear-content": ("clc",),
    "copy-item": ("cp", "copy", "cpi"),
    "expand-archive": (),
    "get-childitem": ("gci", "ls", "dir"),
    "get-content": ("gc", "cat", "type"),
    "get-item": ("gi",),
    "move-item": ("mi", "move", "mv"),
    "new-item": ("ni",),
    "out-file": (),
    "remove-item": ("ri", "rm", "rmdir", "del", "erase", "rd"),
    "rename-item": ("rni", "ren"),
    "set-content": ("sc",),
}


def test_every_registered_cmdlet_alias_is_path_aware():
    missing = []
    for name, aliases in PS_ALIASES.items():
        if name not in sets.PS_NAMED_PATH_CMDS:
            continue
        for alias in aliases:
            if alias not in sets.PATH_AWARE_COMMANDS:
                missing.append((name, alias))
    assert missing == [], f"别名未登记路径感知命令表: {missing}"


@pytest.mark.parametrize(
    "table",
    [
        sets.READ_CMDS,
        sets.WRITE_CMDS,
        sets.DELETE_CMDS,
        sets.PS_NAMED_PATH_CMDS,
        sets.DOWNLOAD_CMDS,
        sets.PROCESS_REDIRECT_CMDS,
    ],
    ids=[
        "READ_CMDS",
        "WRITE_CMDS",
        "DELETE_CMDS",
        "PS_NAMED_PATH_CMDS",
        "DOWNLOAD_CMDS",
        "PROCESS_REDIRECT_CMDS",
    ],
)
def test_axis_tables_are_subset_of_path_aware_commands(table):
    assert table - sets.PATH_AWARE_COMMANDS == set()


@pytest.mark.parametrize("alias", ["ac"])
def test_add_content_alias_is_registered_on_every_axis(alias):
    assert alias in sets.PATH_AWARE_COMMANDS
    assert alias in sets.WRITE_CMDS
    assert alias in sets.PS_NAMED_PATH_CMDS


@pytest.mark.parametrize("spelling", ["Add-Content", "ac"])
def test_add_content_spellings_extract_the_same_write_access(tmp_path, spelling):
    accesses = paths.extract_shell_path_accesses(
        f"{spelling} ./out.txt hi", tmp_path, shell_type="powershell"
    )
    written = [str(path) for path, action in accesses if action == "write"]
    assert written, f"{spelling} 未抽取到写访问: {accesses}"
    assert written[0].replace("\\", "/").endswith("out.txt")
