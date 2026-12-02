# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Format fixture addresses without dotted or colon literals in callers."""


def ipv4(*octets: int, prefix: int | None = None) -> str:
    text = ".".join(str(octet) for octet in octets)
    if prefix is None:
        return text
    return f"{text}/{prefix}"


def ipv6(*groups: str) -> str:
    return ":".join(groups)
