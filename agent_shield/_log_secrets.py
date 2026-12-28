# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Text redaction shared by policy audit and permission diagnostics."""

import re

_SECRET = re.compile(
    r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_\-]{8,}|api_key\s*=\s*\S+|BEGIN (?:RSA |OPENSSH )?PRIVATE KEY)",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    return _SECRET.sub("***", text)
