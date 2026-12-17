"""CodSpeed benchmarks for zttp."""

from __future__ import annotations

import pytest
from pytest_codspeed import BenchmarkFixture

import zttp


@pytest.mark.parametrize("size", [32, 16_384, 310_958, 1_048_576])
def test_h1_send_fixed_length_response(benchmark: BenchmarkFixture, size: int) -> None:
    conn = zttp.Connection(zttp.SERVER)
    body = b"x" * size
    headers = [(b"content-length", str(size).encode())]

    def send_once() -> None:
        conn.send_response(200, headers)
        conn.data_to_send()
        conn.send_data(body)
        conn.data_to_send()
        conn.end_message()
        conn.data_to_send()

    benchmark(send_once)


@pytest.mark.parametrize("size", [32, 16_384, 310_958, 1_048_576])
def test_h1_send_fixed_length_body_parts(benchmark: BenchmarkFixture, size: int) -> None:
    conn = zttp.Connection(zttp.SERVER)
    half = size // 2
    first = b"x" * half
    second = b"y" * (size - half)
    headers = [(b"content-length", str(size).encode())]

    def send_once() -> None:
        conn.send_response(200, headers)
        conn.data_to_send()
        conn.send_data(first)
        conn.data_to_send()
        conn.send_data(second)
        conn.data_to_send()
        conn.end_message()
        conn.data_to_send()

    benchmark(send_once)
