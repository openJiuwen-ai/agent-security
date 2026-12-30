# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""内联代码执行危险检测（contentguard）。"""

from .inline_danger import InlineDangerComponent, scan_inline_danger

__all__ = ["InlineDangerComponent", "scan_inline_danger"]
