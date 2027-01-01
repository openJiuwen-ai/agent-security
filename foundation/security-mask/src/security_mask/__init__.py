# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""调用方传入正则，对流式文本做部分星号替换。"""

from security_mask.secret_variants import build_secret_patterns, collect_matches
from security_mask.stream_mask import StreamSensitiveMask, is_password_field, mask_complete

__all__ = [
    "StreamSensitiveMask",
    "build_secret_patterns",
    "collect_matches",
    "is_password_field",
    "mask_complete",
]
