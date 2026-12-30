# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Business-contract conformance tests between ``security_gateway`` VREC and ``security_accel``.

Owned by ``security_gateway`` so ``foundation/security-accel`` never reverse-depends on
business components. Both the pure-Python fallback and the compiled native backend
(when built) are validated directly against live ``security_gateway.vault.codec`` on
existing VREC wire fixtures, re-encoding output, and malformed-input error contracts.
"""

from __future__ import annotations

import importlib
from typing import Any

import pytest
from security_gateway.vault import (
    CONTAINER_FORMAT,
    CONTAINER_HEADER_SIZE,
    CONTAINER_MAGIC,
    FLAG_ENCRYPTED,
    ContainerField,
    InvalidRecordError,
    Type,
    decode_container,
    encode_container,
)

security_accel = pytest.importorskip("security_accel")
accel_fallback = pytest.importorskip("security_accel._fallback")


def _build_type_map() -> tuple[Type, ...]:
    valid_by_code = {int(member): member for member in Type}
    return tuple(valid_by_code.get(code, Type.INVALID) for code in range(256))


_TYPE_MAP = _build_type_map()


def _build_backends() -> list[Any]:
    backends: list[Any] = [
        pytest.param(security_accel, id="public"),
        pytest.param(accel_fallback, id="fallback"),
    ]
    if security_accel.NATIVE_AVAILABLE:
        accel_native = importlib.import_module("security_accel._native")
        backends.append(pytest.param(accel_native, id="native"))
    return backends


_BACKENDS = _build_backends()


def _pack_raw_field(name_bytes: bytes, type_byte: int, flags: int, value: bytes) -> bytes:
    """Build raw on-disk field bytes directly from the VREC v1 wire specification."""
    return (
        len(name_bytes).to_bytes(2, "big")
        + name_bytes
        + bytes([type_byte, flags])
        + len(value).to_bytes(4, "big")
        + value
    )


def _pack_raw_container(raw_fields: list[bytes], *, trailing: bytes = b"") -> bytes:
    header = CONTAINER_MAGIC + bytes([CONTAINER_FORMAT]) + len(raw_fields).to_bytes(2, "big")
    assert len(header) == CONTAINER_HEADER_SIZE
    return header + b"".join(raw_fields) + trailing


_EXISTING_VREC_FIXTURES = [
    pytest.param(
        _pack_raw_container([]),
        id="empty-container",
    ),
    pytest.param(
        _pack_raw_container([_pack_raw_field(b"a", int(Type.STRING), 0x00, b"xy")]),
        id="single-plaintext-field",
    ),
    pytest.param(
        _pack_raw_container(
            [
                _pack_raw_field(
                    b"credential_blob",
                    int(Type.STRING),
                    FLAG_ENCRYPTED,
                    b"\x01\x02\x03\x04",
                )
            ]
        ),
        id="single-encrypted-field",
    ),
    pytest.param(
        _pack_raw_container(
            [
                _pack_raw_field(
                    b"endpoint",
                    int(Type.STRING),
                    0x00,
                    b"https://api.example.invalid",
                ),
                _pack_raw_field(b"raw_blob", int(Type.BYTES), FLAG_ENCRYPTED, bytes(range(256))),
                _pack_raw_field(b"retries", int(Type.INT64), 0x00, (7).to_bytes(8, "big")),
                _pack_raw_field(b"enabled", int(Type.BOOL), 0x00, b"\x01"),
                _pack_raw_field(b"empty_val", int(Type.BYTES), 0x00, b""),
            ]
        ),
        id="all-defined-types-and-empty-value",
    ),
    pytest.param(
        _pack_raw_container(
            [
                _pack_raw_field("配置_项".encode(), int(Type.STRING), 0x00, "值".encode()),
                _pack_raw_field(
                    "field-αβγ".encode(),
                    int(Type.BYTES),
                    FLAG_ENCRYPTED,
                    b"\xde\xad",
                ),
            ]
        ),
        id="utf8-multibyte-field-names",
    ),
    pytest.param(
        _pack_raw_container([_pack_raw_field(b"legacy", 99, 0x00, b"payload")]),
        id="unknown-type-byte-maps-to-invalid",
    ),
    pytest.param(
        _pack_raw_container(
            [
                _pack_raw_field(b"plain_high_bits", int(Type.STRING), 0xFE, b"v1"),
                _pack_raw_field(b"enc_high_bits", int(Type.STRING), 0xFF, b"v2"),
            ]
        ),
        id="non-bit0-flags-masked-on-decode",
    ),
    pytest.param(
        _pack_raw_container([_pack_raw_field(b"bad\xff\xfeName", int(Type.STRING), 0x00, b"ok")]),
        id="invalid-utf8-name-replaced",
    ),
    pytest.param(
        _pack_raw_container(
            [_pack_raw_field(b"a", int(Type.STRING), 0x00, b"xy")],
            trailing=b"\xaa\xbb\xcc",
        ),
        id="trailing-bytes-ignored-and-stripped-on-reencode",
    ),
]


def _decode_with_backend(backend: Any, raw_blob: bytes) -> list[ContainerField]:
    return backend.vrec_decode(
        raw_blob,
        _TYPE_MAP,
        Type.INVALID,
        ContainerField,
        InvalidRecordError,
    )


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize("raw_blob", _EXISTING_VREC_FIXTURES)
def test_existing_vrec_decode_and_reencode_contract(backend: Any, raw_blob: bytes) -> None:
    """Decoding persisted VREC blobs and re-encoding matches ``codec.py`` byte-for-byte."""
    ref_fields = decode_container(raw_blob)
    accel_fields = _decode_with_backend(backend, raw_blob)

    assert accel_fields == ref_fields
    for got, want in zip(accel_fields, ref_fields):
        assert isinstance(got, ContainerField)
        assert got.type is want.type
        assert got.encrypted is want.encrypted
        assert got.data == want.data

    ref_reencoded = encode_container(ref_fields)
    accel_reencoded = backend.vrec_encode(accel_fields, InvalidRecordError)
    assert accel_reencoded == ref_reencoded

    assert decode_container(accel_reencoded) == ref_fields
    assert _decode_with_backend(backend, ref_reencoded) == ref_fields


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    "fields",
    [
        pytest.param([], id="zero-fields"),
        pytest.param(
            [ContainerField(name="", type=Type.BYTES, encrypted=False, data=b"")],
            id="empty-name-and-data",
        ),
        pytest.param(
            [
                ContainerField(
                    name="endpoint",
                    type=Type.STRING,
                    encrypted=False,
                    data=b"https://service.example.invalid/v1",
                ),
                ContainerField(
                    name="sealed_secret",
                    type=Type.BYTES,
                    encrypted=True,
                    data=bytes(range(64)) * 64,
                ),
                ContainerField(
                    name="generation",
                    type=Type.INT64,
                    encrypted=False,
                    data=(42).to_bytes(8, "big"),
                ),
                ContainerField(
                    name="active",
                    type=Type.BOOL,
                    encrypted=False,
                    data=b"\x01",
                ),
            ],
            id="mixed-realistic-record",
        ),
        pytest.param(
            [
                ContainerField(
                    name=f"field_{idx:03d}",
                    type=Type.STRING if idx % 2 == 0 else Type.BYTES,
                    encrypted=bool(idx % 3 == 0),
                    data=f"val-{idx}".encode(),
                )
                for idx in range(64)
            ],
            id="many-fields-64",
        ),
    ],
)
def test_encode_container_byte_for_byte_contract(
    backend: Any,
    fields: list[ContainerField],
) -> None:
    """Freshly encoded containers match ``encode_container`` byte-for-byte and cross-decode."""
    ref_blob = encode_container(fields)
    accel_blob = backend.vrec_encode(fields, InvalidRecordError)
    assert accel_blob == ref_blob
    assert decode_container(accel_blob) == fields
    assert _decode_with_backend(backend, ref_blob) == fields


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    "raw_blob",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"VRE", id="short-3"),
        pytest.param(b"VREC\x01\x00", id="short-6"),
        pytest.param(b"XXXX\x01\x00\x00", id="bad-magic"),
        pytest.param(b"VREC\x00\x00\x00", id="format-zero"),
        pytest.param(b"VREC\x02\x00\x00", id="format-v2"),
        pytest.param(b"VREC\x7f\x00\x00", id="format-0x7f"),
        pytest.param(
            CONTAINER_MAGIC + bytes([CONTAINER_FORMAT]) + b"\xff\xff",
            id="hostile-count",
        ),
        pytest.param(
            CONTAINER_MAGIC + bytes([CONTAINER_FORMAT]) + (1).to_bytes(2, "big") + b"\xff\xffabc",
            id="hostile-name-len",
        ),
        pytest.param(
            CONTAINER_MAGIC
            + bytes([CONTAINER_FORMAT])
            + (1).to_bytes(2, "big")
            + (1).to_bytes(2, "big")
            + b"a"
            + bytes([int(Type.STRING), 0])
            + (0xFFFFFFFF).to_bytes(4, "big"),
            id="hostile-value-len",
        ),
    ],
)
def test_malformed_vrec_error_contract(backend: Any, raw_blob: bytes) -> None:
    """Malformed headers and hostile lengths raise ``InvalidRecordError`` on both paths."""
    with pytest.raises(InvalidRecordError):
        decode_container(raw_blob)
    with pytest.raises(InvalidRecordError):
        _decode_with_backend(backend, raw_blob)


@pytest.mark.parametrize("backend", _BACKENDS)
def test_every_truncation_offset_raises_invalid_record_error(backend: Any) -> None:
    """Every non-empty strict prefix of a valid container fails with ``InvalidRecordError``."""
    valid = encode_container(
        [
            ContainerField(name="alpha", type=Type.STRING, encrypted=False, data=b"hello"),
            ContainerField(name="beta", type=Type.BYTES, encrypted=True, data=b"\x01\x02\x03"),
        ]
    )
    for cut in range(1, len(valid)):
        truncated = valid[:cut]
        with pytest.raises(InvalidRecordError):
            decode_container(truncated)
        with pytest.raises(InvalidRecordError):
            _decode_with_backend(backend, truncated)


@pytest.mark.parametrize("backend", _BACKENDS)
def test_encode_container_limit_errors_match_contract(backend: Any) -> None:
    """Field count and field-name length limits raise ``InvalidRecordError`` on both paths."""
    oversized_name = [
        ContainerField(name="x" * 65536, type=Type.STRING, encrypted=False, data=b"")
    ]
    with pytest.raises(InvalidRecordError):
        encode_container(oversized_name)
    with pytest.raises(InvalidRecordError):
        backend.vrec_encode(oversized_name, InvalidRecordError)

    too_many_fields = [
        ContainerField(name="a", type=Type.STRING, encrypted=False, data=b"")
    ] * 65536
    with pytest.raises(InvalidRecordError):
        encode_container(too_many_fields)
    with pytest.raises(InvalidRecordError):
        backend.vrec_encode(too_many_fields, InvalidRecordError)
