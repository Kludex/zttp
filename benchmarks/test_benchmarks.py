"""Deterministic CodSpeed benchmarks across HTTP/1.1, HTTP/2, and HTTP/3.

Every benchmark is pure in-memory sans-IO with fixed inputs, fixed seeds, and
fixed timestamps (no sockets, clocks, threads, or OS randomness). Keep-alive
benchmarks warm up once outside ``benchmark()`` so steady-state buffers are
already allocated, and HTTP/2 benchmarks run fixed batches on fresh connections
so stream IDs, HPACK tables, and flow-control windows cannot drift across
iterations.
"""

from __future__ import annotations

import h2.config
import h2.connection
import pytest
from pytest_codspeed import BenchmarkFixture

import zttp

# -- HTTP/1.1 fixtures ---------------------------------------------------------

H1_GET = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"

H1_CHROME_GET = (
    b"GET / HTTP/1.1\r\n"
    b"Host: www.example.com\r\n"
    b"Connection: keep-alive\r\n"
    b'sec-ch-ua: "Chromium";v="130", "Google Chrome";v="130", "Not?A_Brand";v="99"\r\n'
    b"sec-ch-ua-mobile: ?0\r\n"
    b'sec-ch-ua-platform: "macOS"\r\n'
    b"Upgrade-Insecure-Requests: 1\r\n"
    b"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    b"(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36\r\n"
    b"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,"
    b"image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\n"
    b"Sec-Fetch-Site: none\r\n"
    b"Sec-Fetch-Mode: navigate\r\n"
    b"Sec-Fetch-User: ?1\r\n"
    b"Sec-Fetch-Dest: document\r\n"
    b"Accept-Encoding: gzip, deflate, br, zstd\r\n"
    b"Accept-Language: en-US,en;q=0.9\r\n"
    b"Cookie: _ga=GA1.2.1234567890.1700000000; _gid=GA1.2.987654321.1717000000; "
    b"session_id=a1b2c3d4e5f64758a9b0c1d2e3f40516; csrftoken=Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Jh1Gf0De\r\n"
    b"Priority: u=0, i\r\n"
    b"\r\n"
)

H1_PROXIED_GET = (
    b"GET /api/v1/users/123?include=profile HTTP/1.1\r\n"
    b"Host: api.example.com\r\n"
    b"X-Request-ID: 7f3b9c2e4d5a6f8190a1b2c3d4e5f607\r\n"
    b"X-Real-IP: 203.0.113.7\r\n"
    b"X-Forwarded-For: 203.0.113.7\r\n"
    b"X-Forwarded-Host: api.example.com\r\n"
    b"X-Forwarded-Port: 443\r\n"
    b"X-Forwarded-Proto: https\r\n"
    b"X-Forwarded-Scheme: https\r\n"
    b"X-Scheme: https\r\n"
    b"traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n"
    b"authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImFiYzEyMyJ9."
    b"eyJzdWIiOiJ1c2VyXzEyMyIsImlzcyI6Imh0dHBzOi8vYXV0aC5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaSIsImV4cCI6"
    b"MTcxNzI1OTIwMCwiaWF0IjoxNzE3MjU1NjAwLCJzY29wZSI6InJlYWQ6dXNlcnMifQ."
    b"sig_X9yZ2vQ8wR7tU6sP5oN4mL3kJ2hG1fE0dC9bA8z\r\n"
    b"accept: application/json\r\n"
    b"user-agent: python-httpx/0.27.0\r\n"
    b"accept-encoding: gzip, br\r\n"
    b"\r\n"
)

H1_PIPELINED_GET = (
    b"GET /plaintext HTTP/1.1\r\n"
    b"Host: tfb-server\r\n"
    b"Accept: text/plain,text/html;q=0.9,application/xhtml+xml;q=0.9,application/xml;q=0.8,*/*;q=0.7\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
) * 16

H1_RESP_JSON_BODY = b'{"message": "Hello, World!"}'
H1_RESP_JSON = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: uvicorn\r\n"
    b"Date: Wed, 10 Jun 2026 07:28:00 GMT\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(H1_RESP_JSON_BODY)).encode() + b"\r\n"
    b"\r\n" + H1_RESP_JSON_BODY
)


def _chunk(data: bytes) -> bytes:
    return f"{len(data):x}".encode() + b"\r\n" + data + b"\r\n"


H1_RESP_CHUNKED = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: nginx/1.27.0\r\n"
    b"Date: Wed, 10 Jun 2026 07:28:00 GMT\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
    + _chunk(b"<p>" + b"a" * 1021)
    + _chunk(b"b" * 1020 + b"</p>")
    + _chunk(b"<!-- generated -->")
    + b"0\r\n\r\n"
)


def _h1_post(size: int) -> bytes:
    body = b"x" * size
    return (
        b"POST /upload HTTP/1.1\r\n"
        b"Host: files.example.com\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Length: " + str(size).encode() + b"\r\n"
        b"\r\n" + body
    )


H1_UPLOAD_16K = _h1_post(16_384)
H1_UPLOAD_16K_SEGMENTS = tuple(H1_UPLOAD_16K[offset : offset + 1448] for offset in range(0, len(H1_UPLOAD_16K), 1448))
H1_UPLOAD_300K = _h1_post(310_958)

# -- HTTP/2 fixtures -----------------------------------------------------------

H2_GET_HEADERS: list[tuple[bytes, bytes]] = [(b"host", b"example.com")]

H2_CHROME_HEADERS: list[tuple[bytes, bytes]] = [
    (b"host", b"www.example.com"),
    (b"sec-ch-ua", b'"Chromium";v="130", "Google Chrome";v="130", "Not?A_Brand";v="99"'),
    (b"sec-ch-ua-mobile", b"?0"),
    (b"sec-ch-ua-platform", b'"macOS"'),
    (b"upgrade-insecure-requests", b"1"),
    (
        b"user-agent",
        b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        b"(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    ),
    (
        b"accept",
        b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,"
        b"image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    ),
    (b"sec-fetch-site", b"none"),
    (b"sec-fetch-mode", b"navigate"),
    (b"sec-fetch-user", b"?1"),
    (b"sec-fetch-dest", b"document"),
    (b"accept-encoding", b"gzip, deflate, br, zstd"),
    (b"accept-language", b"en-US,en;q=0.9"),
    (
        b"cookie",
        b"_ga=GA1.2.1234567890.1700000000; _gid=GA1.2.987654321.1717000000; "
        b"session_id=a1b2c3d4e5f64758a9b0c1d2e3f40516; csrftoken=Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Jh1Gf0De",
    ),
    (b"priority", b"u=0, i"),
]

H2_PROXIED_HEADERS: list[tuple[bytes, bytes]] = [
    (b"host", b"api.example.com"),
    (b"x-request-id", b"7f3b9c2e4d5a6f8190a1b2c3d4e5f607"),
    (b"x-real-ip", b"203.0.113.7"),
    (b"x-forwarded-for", b"203.0.113.7"),
    (b"x-forwarded-host", b"api.example.com"),
    (b"x-forwarded-port", b"443"),
    (b"x-forwarded-proto", b"https"),
    (b"x-forwarded-scheme", b"https"),
    (b"x-scheme", b"https"),
    (b"traceparent", b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
    (
        b"authorization",
        b"Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImFiYzEyMyJ9."
        b"eyJzdWIiOiJ1c2VyXzEyMyIsImlzcyI6Imh0dHBzOi8vYXV0aC5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaSIsImV4cCI6"
        b"MTcxNzI1OTIwMCwiaWF0IjoxNzE3MjU1NjAwLCJzY29wZSI6InJlYWQ6dXNlcnMifQ."
        b"sig_X9yZ2vQ8wR7tU6sP5oN4mL3kJ2hG1fE0dC9bA8z",
    ),
    (b"accept", b"application/json"),
    (b"user-agent", b"python-httpx/0.27.0"),
    (b"accept-encoding", b"gzip, br"),
]

H2_RESP_JSON_HEADERS: list[tuple[bytes, bytes]] = [
    (b"server", b"uvicorn"),
    (b"date", b"Wed, 10 Jun 2026 07:28:00 GMT"),
    (b"content-type", b"application/json"),
    (b"content-length", str(len(H1_RESP_JSON_BODY)).encode()),
]


def _encode_h2_requests(
    headers: list[tuple[bytes, bytes]],
    count: int,
    *,
    method: bytes = b"GET",
    path: bytes = b"/",
    body: bytes = b"",
) -> bytes:
    client = zttp.Connection(zttp.CLIENT, protocol=zttp.HTTP2)
    for _ in range(count):
        if body:
            stream = client.send_request(method, path, b"2", headers)
            stream.send_data(body)
            stream.end_message()
        else:
            client.send_request(method, path, b"2", headers, end_stream=True)
    return client.data_to_send()


def _encode_h2_responses(count: int) -> tuple[bytes, bytes]:
    client = zttp.Connection(zttp.CLIENT, protocol=zttp.HTTP2)
    server = zttp.Connection(zttp.SERVER, protocol=zttp.HTTP2)
    for _ in range(count):
        client.send_request(b"GET", b"/api/items", b"2", H2_GET_HEADERS, end_stream=True)
    client_wire = client.data_to_send()
    server.receive_data(client_wire)
    while (ev := server.next_event()) is not zttp.NEED_DATA:
        if isinstance(ev, zttp.Request):
            stream = server.stream(ev.stream_id)
            stream.send_response(200, H2_RESP_JSON_HEADERS)
            stream.send_data(H1_RESP_JSON_BODY)
            stream.end_message()
    return client_wire, server.data_to_send()


def _encode_h2_requests_huffman(
    headers: list[tuple[bytes, bytes]],
    count: int,
    *,
    path: bytes = b"/",
) -> bytes:
    enc = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    enc.initiate_connection()
    authority = next(v for k, v in headers if k == b"host")
    base_regular = [(k, v) for k, v in headers if k != b"host"]
    for i in range(count):
        # Vary per-stream values so every stream exercises Huffman literal decoding
        # rather than hitting the HPACK dynamic table after stream 1.
        suffix = f"-{i:02d}".encode()
        stream_headers = [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", authority),
            (b":path", path + (b"&req=" if b"?" in path else b"?req=") + suffix[1:]),
            *((k, v + suffix if k in (b"x-request-id", b"cookie", b"authorization") else v) for k, v in base_regular),
        ]
        enc.send_headers(1 + i * 2, stream_headers, end_stream=True)
    wire = enc.data_to_send()
    # Sanity-check once at import time that zttp parses all `count` streams cleanly.
    verify = zttp.Connection(zttp.SERVER, protocol=zttp.HTTP2)
    verify.receive_data(wire)
    requests = 0
    while (ev := verify.next_event()) is not zttp.NEED_DATA:
        if isinstance(ev, zttp.Request):
            requests += 1
    assert requests == count
    return wire


H2_WIRE_16_GET = _encode_h2_requests(H2_GET_HEADERS, 16)
H2_WIRE_16_CHROME = _encode_h2_requests(H2_CHROME_HEADERS, 16)
H2_WIRE_16_PROXIED = _encode_h2_requests(H2_PROXIED_HEADERS, 16, path=b"/api/v1/users/123?include=profile")
H2_WIRE_16_CHROME_HUFFMAN = _encode_h2_requests_huffman(H2_CHROME_HEADERS, 16)
H2_WIRE_16_PROXIED_HUFFMAN = _encode_h2_requests_huffman(
    H2_PROXIED_HEADERS, 16, path=b"/api/v1/users/123?include=profile"
)
H2_WIRE_UPLOAD_16K = _encode_h2_requests(
    [(b"host", b"files.example.com"), (b"content-type", b"application/octet-stream"), (b"content-length", b"16384")],
    1,
    method=b"POST",
    path=b"/upload",
    body=b"x" * 16_384,
)
_, H2_WIRE_16_RESPONSES = _encode_h2_responses(16)

# -- HTTP/3 deterministic fixtures ---------------------------------------------

H3_SERVER_PUBLIC_KEY = bytes.fromhex(
    "04"
    "2ca00e33928e5b66cc63a70e91c78f5d9e0db34711f9108778151912d389c5"
    "89c6c886572fd6dad9d01e0b98c5fec3276e9a2e4b89705140f564f7eb65016b95"
)
H3_TRANSPORT_PARAMS = zttp.QuicTransportParameters(
    initial_max_data=1 << 30,
    initial_max_stream_data_bidi_local=1 << 20,
    initial_max_stream_data_bidi_remote=1 << 20,
    initial_max_stream_data_uni=1 << 20,
    initial_max_streams_bidi=1 << 20,
    initial_max_streams_uni=16,
)
H3_API_REQUEST_HEADERS: list[tuple[bytes, bytes]] = [
    (b"host", b"bench.test"),
    (b"user-agent", b"bench/1.0"),
    (b"accept", b"application/json"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"authorization", b"Bearer abcdef0123456789"),
]
H3_API_RESPONSE_HEADERS: list[tuple[bytes, bytes]] = [
    (b"content-type", b"application/json"),
    (b"content-length", str(len(H1_RESP_JSON_BODY)).encode()),
]


def _h3_handshake_pair() -> tuple[zttp.H3Connection, zttp.H3Connection, int]:
    client = zttp.Connection(
        zttp.CLIENT,
        protocol=zttp.HTTP3,
        transport_params=H3_TRANSPORT_PARAMS,
        random=b"\x44" * 32,
        ephemeral_seed=b"\x55" * 32,
        connection_id=b"\x11\x22\x33\x44",
        alpn=b"h3",
        server_name=b"bench.test",
        server_certificate=H3_SERVER_PUBLIC_KEY,
    )
    server = zttp.Connection(
        zttp.SERVER,
        protocol=zttp.HTTP3,
        credentials=zttp.TlsCredentials(certificate=H3_SERVER_PUBLIC_KEY, private_key=b"\x42" * 32),
        transport_params=H3_TRANSPORT_PARAMS,
        random=b"\xab" * 32,
        ephemeral_seed=b"\x33" * 32,
    )
    now = 1_000
    for _ in range(4):
        for dgram in client.data_to_send():
            server.receive_datagram(dgram, now)
        now += 1_000
        for dgram in server.data_to_send():
            client.receive_datagram(dgram, now)
        now += 1_000
    assert client.handshake_complete()
    return client, server, now


# -- HTTP/1.1 read benchmarks --------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "rounds"),
    [
        pytest.param(H1_GET, 100, id="get"),
        pytest.param(H1_CHROME_GET, 50, id="chrome"),
        pytest.param(H1_PROXIED_GET, 50, id="proxied"),
    ],
)
def test_h1_parse_request_headers(benchmark: BenchmarkFixture, raw: bytes, rounds: int) -> None:
    conn = zttp.Connection(zttp.SERVER)

    def parse_once() -> None:
        conn.receive_data(raw)
        while conn.next_event() is not zttp.NEED_DATA:
            pass
        conn.start_next_cycle()

    parse_once()

    def run() -> None:
        for _ in range(rounds):
            parse_once()

    benchmark(run)


@pytest.mark.parametrize(
    ("raw", "rounds"),
    [
        pytest.param(H1_UPLOAD_16K, 50, id="16k"),
        pytest.param(H1_UPLOAD_300K, 20, id="300k"),
    ],
)
def test_h1_parse_request_post_body(benchmark: BenchmarkFixture, raw: bytes, rounds: int) -> None:
    conn = zttp.Connection(zttp.SERVER)

    def parse_once() -> None:
        conn.receive_data(raw)
        while conn.next_event() is not zttp.NEED_DATA:
            pass
        conn.start_next_cycle()

    parse_once()

    def run() -> None:
        for _ in range(rounds):
            parse_once()

    benchmark(run)


def test_h1_parse_request_post_fragmented(benchmark: BenchmarkFixture) -> None:
    conn = zttp.Connection(zttp.SERVER)

    def parse_once() -> None:
        for segment in H1_UPLOAD_16K_SEGMENTS:
            conn.receive_data(segment)
            while conn.next_event() is not zttp.NEED_DATA:
                pass
        conn.start_next_cycle()

    parse_once()

    def run() -> None:
        for _ in range(10):
            parse_once()

    benchmark(run)


def test_h1_parse_request_pipelined(benchmark: BenchmarkFixture) -> None:
    def run() -> None:
        for _ in range(10):
            conn = zttp.Connection(zttp.SERVER)
            conn.receive_data(H1_PIPELINED_GET)
            done = 0
            while (ev := conn.next_event()) is not zttp.NEED_DATA:
                if (isinstance(ev, zttp.Request) and ev.end_stream) or isinstance(ev, zttp.EndOfMessage):
                    done += 1
                    if done < 16:
                        conn.start_next_cycle()
            assert done == 16

    benchmark(run)


@pytest.mark.parametrize(
    ("raw", "rounds"),
    [
        pytest.param(H1_RESP_JSON, 100, id="json"),
        pytest.param(H1_RESP_CHUNKED, 50, id="chunked"),
    ],
)
def test_h1_parse_response(benchmark: BenchmarkFixture, raw: bytes, rounds: int) -> None:
    conn = zttp.Connection(zttp.CLIENT)

    def parse_once() -> None:
        conn.receive_data(raw)
        while conn.next_event() is not zttp.NEED_DATA:
            pass
        conn.start_next_cycle()

    parse_once()

    def run() -> None:
        for _ in range(rounds):
            parse_once()

    benchmark(run)


# -- HTTP/1.1 write and keep-alive cycle benchmarks ----------------------------


@pytest.mark.parametrize(
    "size",
    [
        pytest.param(32, id="32_x100"),
        pytest.param(16_384, id="16k_x100"),
        pytest.param(310_958, id="300k_x100"),
        pytest.param(1_048_576, id="1m_x100"),
    ],
)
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

    send_once()

    def run() -> None:
        for _ in range(100):
            send_once()

    benchmark(run)


@pytest.mark.parametrize(
    "size",
    [
        pytest.param(32, id="32_x100"),
        pytest.param(16_384, id="16k_x100"),
        pytest.param(310_958, id="300k_x100"),
        pytest.param(1_048_576, id="1m_x100"),
    ],
)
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

    send_once()

    def run() -> None:
        for _ in range(100):
            send_once()

    benchmark(run)


def test_h1_send_chunked_response(benchmark: BenchmarkFixture) -> None:
    conn = zttp.Connection(zttp.SERVER)
    chunk = b"x" * 16_384
    headers = [(b"transfer-encoding", b"chunked")]

    def send_once() -> None:
        conn.send_response(200, headers)
        conn.data_to_send()
        conn.send_data(chunk)
        conn.data_to_send()
        conn.end_message()
        conn.data_to_send()

    send_once()

    def run() -> None:
        for _ in range(50):
            send_once()

    benchmark(run)


def test_h1_keep_alive_cycle(benchmark: BenchmarkFixture) -> None:
    conn = zttp.Connection(zttp.SERVER)
    body = H1_RESP_JSON_BODY
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]

    def cycle() -> None:
        conn.receive_data(H1_GET)
        while conn.next_event() is not zttp.NEED_DATA:
            pass
        conn.send_response(200, headers)
        conn.data_to_send()
        conn.send_data(body)
        conn.data_to_send()
        conn.end_message()
        conn.data_to_send()
        conn.start_next_cycle()

    cycle()

    def run() -> None:
        for _ in range(100):
            cycle()

    benchmark(run)


# -- HTTP/2 benchmarks ---------------------------------------------------------


@pytest.mark.parametrize(
    "wire",
    [
        pytest.param(H2_WIRE_16_GET, id="16_get"),
        pytest.param(H2_WIRE_16_CHROME, id="16_chrome"),
        pytest.param(H2_WIRE_16_PROXIED, id="16_proxied"),
    ],
)
def test_h2_parse_requests_multiplexed(benchmark: BenchmarkFixture, wire: bytes) -> None:
    def run() -> None:
        for _ in range(10):
            server = zttp.Connection(zttp.SERVER, protocol=zttp.HTTP2)
            server.receive_data(wire)
            while server.next_event() is not zttp.NEED_DATA:
                pass

    benchmark(run)


@pytest.mark.parametrize(
    "wire",
    [
        pytest.param(H2_WIRE_16_CHROME_HUFFMAN, id="16_chrome"),
        pytest.param(H2_WIRE_16_PROXIED_HUFFMAN, id="16_proxied"),
    ],
)
def test_h2_parse_requests_huffman(benchmark: BenchmarkFixture, wire: bytes) -> None:
    def run() -> None:
        for _ in range(10):
            server = zttp.Connection(zttp.SERVER, protocol=zttp.HTTP2)
            server.receive_data(wire)
            while server.next_event() is not zttp.NEED_DATA:
                pass

    benchmark(run)


def test_h2_parse_upload_16k(benchmark: BenchmarkFixture) -> None:
    def run() -> None:
        for _ in range(20):
            server = zttp.Connection(zttp.SERVER, protocol=zttp.HTTP2)
            server.receive_data(H2_WIRE_UPLOAD_16K)
            while server.next_event() is not zttp.NEED_DATA:
                pass

    benchmark(run)


def test_h2_parse_responses_multiplexed(benchmark: BenchmarkFixture) -> None:
    def run() -> None:
        for _ in range(10):
            client = zttp.Connection(zttp.CLIENT, protocol=zttp.HTTP2)
            for _ in range(16):
                client.send_request(b"GET", b"/api/items", b"2", H2_GET_HEADERS, end_stream=True)
            client.data_to_send()
            client.receive_data(H2_WIRE_16_RESPONSES)
            while client.next_event() is not zttp.NEED_DATA:
                pass

    benchmark(run)


def test_h2_roundtrip_multiplexed(benchmark: BenchmarkFixture) -> None:
    def run() -> None:
        client = zttp.Connection(zttp.CLIENT, protocol=zttp.HTTP2)
        server = zttp.Connection(zttp.SERVER, protocol=zttp.HTTP2)
        for _ in range(16):
            client.send_request(b"GET", b"/api/items", b"2", H2_GET_HEADERS, end_stream=True)
        server.receive_data(client.data_to_send())
        while (ev := server.next_event()) is not zttp.NEED_DATA:
            if isinstance(ev, zttp.Request):
                stream = server.stream(ev.stream_id)
                stream.send_response(200, H2_RESP_JSON_HEADERS)
                stream.send_data(H1_RESP_JSON_BODY)
                stream.end_message()
        client.receive_data(server.data_to_send())
        while client.next_event() is not zttp.NEED_DATA:
            pass

    benchmark(run)


@pytest.mark.parametrize("size", [16_384, 65_536])
def test_h2_send_response_body(benchmark: BenchmarkFixture, size: int) -> None:
    body = b"x" * size
    resp_headers = [(b"content-length", str(size).encode())]

    def run() -> None:
        client = zttp.Connection(zttp.CLIENT, protocol=zttp.HTTP2)
        server = zttp.Connection(zttp.SERVER, protocol=zttp.HTTP2)
        client.send_request(b"GET", b"/asset", b"2", H2_GET_HEADERS, end_stream=True)
        server.receive_data(client.data_to_send())
        while (ev := server.next_event()) is not zttp.NEED_DATA:
            if isinstance(ev, zttp.Request):
                stream = server.stream(ev.stream_id)
                stream.send_response(200, resp_headers)
                stream.send_data(body)
                stream.end_message()
        received = 0
        while out := server.data_to_send():
            client.receive_data(out)
            while (ev := client.next_event()) is not zttp.NEED_DATA:
                if isinstance(ev, zttp.Data):
                    received += len(ev.data)
            if ack := client.data_to_send():
                server.receive_data(ack)
                while server.next_event() is not zttp.NEED_DATA:
                    pass
        assert received == size

    benchmark(run)


# -- HTTP/3 benchmarks ---------------------------------------------------------


def test_h3_handshake(benchmark: BenchmarkFixture) -> None:
    benchmark(_h3_handshake_pair)


def test_h3_roundtrip_get(benchmark: BenchmarkFixture) -> None:
    def roundtrip(client: zttp.H3Connection, server: zttp.H3Connection, ts: int) -> None:
        client.send_request(
            b"GET",
            b"/api/v1/users/12345?include=profile",
            b"3",
            H3_API_REQUEST_HEADERS,
            end_stream=True,
        )
        for dgram in client.data_to_send():
            server.receive_datagram(dgram, ts)
        while (ev := server.next_event()) is not zttp.NEED_DATA:
            if isinstance(ev, zttp.Request):
                stream = server.stream(ev.stream_id)
                stream.send_response(200, H3_API_RESPONSE_HEADERS)
                stream.send_data(H1_RESP_JSON_BODY)
                stream.end_message()
        for dgram in server.data_to_send():
            client.receive_datagram(dgram, ts)
        while client.next_event() is not zttp.NEED_DATA:
            pass

    def setup() -> tuple[tuple[zttp.H3Connection, zttp.H3Connection, int], dict[str, object]]:
        client, server, now = _h3_handshake_pair()
        ts = now + 100
        client.send_request(
            b"GET",
            b"/api/v1/users/12345?include=profile",
            b"3",
            H3_API_REQUEST_HEADERS,
            end_stream=True,
        )
        for dgram in client.data_to_send():
            server.receive_datagram(dgram, ts)
        while (ev := server.next_event()) is not zttp.NEED_DATA:
            if isinstance(ev, zttp.Request):
                stream = server.stream(ev.stream_id)
                stream.send_response(200, H3_API_RESPONSE_HEADERS)
                stream.send_data(H1_RESP_JSON_BODY)
                stream.end_message()
        for dgram in server.data_to_send():
            client.receive_datagram(dgram, ts)
        saw_response = False
        saw_eom = False
        while (ev := client.next_event()) is not zttp.NEED_DATA:
            if isinstance(ev, zttp.Response) and ev.status_code == 200:
                saw_response = True
            elif isinstance(ev, zttp.EndOfMessage):
                saw_eom = True
        assert saw_response and saw_eom
        return (client, server, ts), {}

    def run(client: zttp.H3Connection, server: zttp.H3Connection, now: int) -> None:
        for i in range(1, 33):
            roundtrip(client, server, now + i * 100)

    benchmark.pedantic(run, setup=setup)


def test_h3_roundtrip_response_body_16k(benchmark: BenchmarkFixture) -> None:
    body = b"x" * 16_384
    resp_headers = [(b"content-length", str(len(body)).encode())]

    def roundtrip(client: zttp.H3Connection, server: zttp.H3Connection, ts: int) -> None:
        client.send_request(b"GET", b"/asset", b"3", [(b"host", b"bench.test")], end_stream=True)
        done = False
        while not done:
            for dgram in client.data_to_send():
                server.receive_datagram(dgram, ts)
            while (ev := server.next_event()) is not zttp.NEED_DATA:
                if isinstance(ev, zttp.Request):
                    stream = server.stream(ev.stream_id)
                    stream.send_response(200, resp_headers)
                    stream.send_data(body)
                    stream.end_message()
            for dgram in server.data_to_send():
                client.receive_datagram(dgram, ts)
            while (ev := client.next_event()) is not zttp.NEED_DATA:
                if isinstance(ev, zttp.EndOfMessage):
                    done = True

    def setup() -> tuple[tuple[zttp.H3Connection, zttp.H3Connection, int], dict[str, object]]:
        client, server, now = _h3_handshake_pair()
        ts = now + 100
        client.send_request(b"GET", b"/asset", b"3", [(b"host", b"bench.test")], end_stream=True)
        done = False
        saw_response = False
        received = 0
        while not done:
            for dgram in client.data_to_send():
                server.receive_datagram(dgram, ts)
            while (ev := server.next_event()) is not zttp.NEED_DATA:
                if isinstance(ev, zttp.Request):
                    stream = server.stream(ev.stream_id)
                    stream.send_response(200, resp_headers)
                    stream.send_data(body)
                    stream.end_message()
            for dgram in server.data_to_send():
                client.receive_datagram(dgram, ts)
            while (ev := client.next_event()) is not zttp.NEED_DATA:
                if isinstance(ev, zttp.Response) and ev.status_code == 200:
                    saw_response = True
                elif isinstance(ev, zttp.Data):
                    received += len(ev.data)
                elif isinstance(ev, zttp.EndOfMessage):
                    done = True
        assert saw_response and received == len(body)
        return (client, server, ts), {}

    def run(client: zttp.H3Connection, server: zttp.H3Connection, now: int) -> None:
        for i in range(1, 5):
            roundtrip(client, server, now + i * 100)

    benchmark.pedantic(run, setup=setup)
