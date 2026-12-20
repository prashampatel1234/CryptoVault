import os

import pytest

from cryptovault import kdf
from cryptovault.keys import generate_identity

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

FAST = kdf.FAST_INSECURE


@pytest.fixture
def identity():
    return generate_identity()


@pytest.fixture
def make_file(tmp_path):
    def _make(data: bytes, name: str = "plain.bin"):
        path = tmp_path / name
        path.write_bytes(data)
        return path

    return _make
