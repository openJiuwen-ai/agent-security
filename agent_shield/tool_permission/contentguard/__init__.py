# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""contentguard：命令混淆检测（视图层）。"""

from .normalize import nfkc_normalize, normalize_command_text, strip_invisible
from .obfuscation import CommandViewsComponent, scan_obfuscation

__all__ = [
    "CommandViewsComponent",
    "nfkc_normalize",
    "normalize_command_text",
    "scan_obfuscation",
    "strip_invisible",
]
