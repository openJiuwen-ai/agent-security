"""The anonymous file the etcd client reads its TLS material from."""

from __future__ import annotations

import os
import sys

import pytest

from security_gateway.vault.errors import InvalidError
from security_gateway.vault.memfd import Memfd


@pytest.mark.skipif(sys.platform != "linux", reason="memfd is Linux-only")
def test_the_material_is_readable_through_the_path():
    data = b"-----BEGIN PRIVATE KEY-----\nsecret\n"
    with Memfd(data, "test-material") as material:
        assert os.path.exists(material.path)
        with open(material.path, "rb") as handle:
            assert handle.read() == data


@pytest.mark.skipif(sys.platform != "linux", reason="memfd is Linux-only")
def test_closing_removes_the_path():
    material = Memfd(b"secret", "test-close")
    path = material.path
    material.close()
    assert not os.path.exists(path)
    with pytest.raises(InvalidError):
        _ = material.path


def test_empty_material_is_refused():
    with pytest.raises(InvalidError):
        Memfd(b"", "empty")
