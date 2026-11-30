from __future__ import annotations

import pytest

import zttp
from tests.conftest import drain


def _parse(data: bytes) -> zttp.H1Connection:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(data)
    list(drain(conn))
    return conn


def test_should_close_explicit() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert conn.should_close() is True


def test_should_close_keep_alive_default_for_1_1() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert conn.should_close() is False


def test_should_close_1_0_closes_by_default() -> None:
    conn = _parse(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
    assert conn.should_close() is True


def test_should_close_1_0_with_keep_alive_stays_open() -> None:
    conn = _parse(b"GET / HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
    assert conn.should_close() is False


def test_should_close_token_in_list() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, close\r\n\r\n")
    assert conn.should_close() is True


def test_should_close_resets_after_cycle() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    list(drain(conn))
    assert conn.should_close() is True
    conn.start_next_cycle()
    conn.receive_data(b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n")
    list(drain(conn))
    assert conn.should_close() is False


def test_client_should_close_explicit_response_close() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.receive_data(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Response)
    assert conn.should_close() is True


def test_client_should_close_for_close_delimited_response() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.receive_data(b"HTTP/1.1 200 OK\r\n\r\nbody")
    assert isinstance(conn.next_event(), zttp.Response)
    assert conn.should_close() is True


def _respond(*headers: tuple[bytes, bytes]) -> zttp.H1Connection:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert conn.should_close() is False
    conn.send_response(200, [(b"content-length", b"0"), *headers])
    conn.end_message()
    return conn


def test_should_close_for_locally_sent_response_close() -> None:
    assert _respond((b"connection", b"close")).should_close() is True


def test_should_close_for_locally_sent_response_token_in_list() -> None:
    assert _respond((b"connection", b"keep-alive, close")).should_close() is True


def test_should_close_for_locally_sent_response_is_case_insensitive() -> None:
    assert _respond((b"Connection", b"CLOSE")).should_close() is True


def test_locally_sent_response_without_close_stays_open() -> None:
    assert _respond((b"connection", b"keep-alive")).should_close() is False
    assert _respond().should_close() is False


def test_should_close_for_locally_sent_request_close() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"1.1", [(b"Host", b"x"), (b"Connection", b"close")])
    conn.end_message()
    assert conn.should_close() is True


def test_peer_close_is_added_to_response() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Close\r\n\r\n")
    conn.send_response(200, [(b"content-length", b"0")])
    conn.end_message()
    assert conn.should_close() is True
    assert conn.data_to_send() == b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nConnection: close\r\n\r\n"


def test_peer_close_is_not_duplicated_in_response() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    conn.send_response(200, [(b"content-length", b"0"), (b"connection", b"keep-alive, close")])
    assert conn.data_to_send().lower().count(b"connection:") == 1


def test_peer_close_is_added_after_many_response_headers() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    headers = [(f"x-{index}".encode(), b"value") for index in range(17)]
    conn.send_response(204, headers)
    assert conn.data_to_send().endswith(b"Connection: close\r\n\r\n")


def test_peer_close_is_added_only_to_the_final_response() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    conn.send_informational(100)
    conn.send_response(204)
    assert conn.data_to_send() == b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"


def test_rejected_response_does_not_set_should_close() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    with pytest.raises(zttp.LocalProtocolError):
        conn.send_response(204, [(b"transfer-encoding", b"chunked"), (b"connection", b"close")])
    assert conn.should_close() is False
    assert conn.data_to_send() == b""


def test_rejected_response_preserves_an_existing_close() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    with pytest.raises(zttp.LocalProtocolError):
        conn.send_response(204, [(b"transfer-encoding", b"chunked")])
    assert conn.should_close() is True


def test_should_close_for_locally_sent_1_0_request() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"1.0", [(b"Host", b"x")])
    conn.end_message()
    assert conn.should_close() is True


def test_should_close_for_locally_sent_1_0_request_with_the_http_prefix() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"HTTP/1.0", [(b"Host", b"x")])
    conn.end_message()
    assert conn.data_to_send().startswith(b"GET / HTTP/1.0\r\n")
    assert conn.should_close() is True


def test_locally_sent_1_0_request_with_keep_alive_stays_open() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"1.0", [(b"Host", b"x"), (b"Connection", b"keep-alive")])
    conn.end_message()
    assert conn.should_close() is False


def test_locally_sent_request_close_survives_a_response_without_close() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"1.1", [(b"Host", b"x"), (b"Connection", b"close")])
    conn.end_message()
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Response)
    assert conn.should_close() is True


def test_locally_sent_request_close_does_not_leak_into_the_next_cycle() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/a", b"1.1", [(b"Host", b"x"), (b"Connection", b"close")])
    conn.end_message()
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    list(drain(conn))
    assert conn.should_close() is True
    conn.start_next_cycle()
    conn.send_request(b"GET", b"/b", b"1.1", [(b"Host", b"x")])
    conn.end_message()
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Response)
    assert conn.should_close() is False


def test_upgrade_websocket() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert conn.upgrade() == b"websocket"


def test_upgrade_none_without_connection_token() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n")
    assert conn.upgrade() is None


def test_upgrade_none_for_plain_request() -> None:
    conn = _parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert conn.upgrade() is None


def test_upgrade_resets_after_cycle() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    list(drain(conn))
    assert conn.upgrade() == b"websocket"
    conn.start_next_cycle()
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    list(drain(conn))
    assert conn.upgrade() is None


CONNECT_HEADERS = [(b"host", b"example.com:443")]
UPGRADE_HEADERS = [(b"host", b"example.com"), (b"connection", b"upgrade"), (b"upgrade", b"websocket")]
SWITCHING_PROTOCOLS = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"


def _assert_switched(conn: zttp.H1Connection) -> None:
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL
    with pytest.raises(zttp.LocalProtocolError, match="switched protocols"):
        conn.receive_data(b"more")
    with pytest.raises(zttp.LocalProtocolError, match="switched protocols"):
        conn.start_next_cycle()


def test_client_switches_to_a_tunnel_after_a_2xx_to_connect() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 200 Connection established\r\n\r\nTUNNEL-BYTES")
    response = conn.next_event()
    assert isinstance(response, zttp.Response)
    assert response.status_code == 200
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    _assert_switched(conn)
    assert conn.trailing_data() == b"TUNNEL-BYTES"
    assert conn.trailing_data() == b"TUNNEL-BYTES"
    with pytest.raises(zttp.LocalProtocolError, match="switched protocols"):
        conn.send_request(b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com")])


def test_client_ignores_framing_headers_on_a_2xx_to_connect() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)
    conn.data_to_send()
    conn.receive_data(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: five\r\nContent-Length: 5\r\n\r\n"
        b"5\r\nhello\r\n0\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL
    assert conn.trailing_data() == b"5\r\nhello\r\n0\r\n\r\n"


def test_client_hands_back_a_large_tunnel_read() -> None:
    tunnel = bytes(range(256)) * 64
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 200 Connection established\r\n\r\n" + tunnel)
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL
    assert conn.trailing_data() == tunnel


def test_client_keeps_http_after_a_non_2xx_to_connect() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 3\r\n\r\nabc")
    response = conn.next_event()
    assert isinstance(response, zttp.Response)
    assert response.status_code == 407
    data = conn.next_event()
    assert isinstance(data, zttp.Data)
    assert data.data == b"abc"
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.NEED_DATA
    with pytest.raises(zttp.LocalProtocolError, match="needs a switched connection"):
        conn.trailing_data()
    conn.start_next_cycle()


def test_client_switches_protocols_after_a_101() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(SWITCHING_PROTOCOLS + b"\x81\x05hello")
    response = conn.next_event()
    assert isinstance(response, zttp.Response)
    assert response.status_code == 101
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    _assert_switched(conn)
    assert conn.trailing_data() == b"\x81\x05hello"


def test_client_rejects_a_101_to_a_request_without_an_upgrade_offer() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com")])
    conn.data_to_send()
    conn.receive_data(SWITCHING_PROTOCOLS)
    with pytest.raises(zttp.RemoteProtocolError, match="offering its protocol"):
        conn.next_event()
    with pytest.raises(zttp.RemoteProtocolError):
        conn.next_event()


def test_client_rejects_a_101_to_an_empty_upgrade_offer() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(
        b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com"), (b"connection", b"upgrade"), (b"upgrade", b"")]
    )
    conn.data_to_send()
    conn.receive_data(SWITCHING_PROTOCOLS)
    with pytest.raises(zttp.RemoteProtocolError, match="offering its protocol"):
        conn.next_event()


def test_client_rejects_a_101_selecting_a_protocol_it_did_not_offer() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n")
    with pytest.raises(zttp.RemoteProtocolError, match="offering its protocol"):
        conn.next_event()


def test_client_rejects_a_101_without_an_upgrade_header() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
    with pytest.raises(zttp.RemoteProtocolError, match="offering its protocol"):
        conn.next_event()


def test_client_rejects_a_101_before_the_request_is_complete() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"POST", b"/chat", b"HTTP/1.1", [*UPGRADE_HEADERS, (b"content-length", b"3")])
    conn.data_to_send()
    conn.receive_data(SWITCHING_PROTOCOLS)
    with pytest.raises(zttp.RemoteProtocolError, match="complete request"):
        conn.next_event()


def test_client_cannot_write_http_between_a_101_and_its_end_of_message() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.end_message()
    conn.receive_data(SWITCHING_PROTOCOLS)
    assert isinstance(conn.next_event(), zttp.Response)
    with pytest.raises(zttp.LocalProtocolError, match="switched protocols"):
        conn.send_request(b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com")])
    assert conn.data_to_send() == b""
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_client_hands_back_a_101_after_an_informational_response_in_a_large_read() -> None:
    frames = bytes(range(256)) * 64
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + SWITCHING_PROTOCOLS + frames)
    informational = conn.next_event()
    assert isinstance(informational, zttp.Response)
    assert informational.status_code == 103
    switching = conn.next_event()
    assert isinstance(switching, zttp.Response)
    assert switching.status_code == 101
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL
    assert conn.trailing_data() == frames


def test_client_hands_back_tunnel_bytes_that_arrived_before_eof() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 200 Connection established\r\n\r\nLAST-BYTES")
    conn.receive_data(b"")
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL
    assert conn.trailing_data() == b"LAST-BYTES"


def test_client_keeps_http_after_a_non_101_to_an_upgrade_request() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.Data)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    conn.start_next_cycle()


def test_server_switches_to_a_tunnel_after_sending_a_2xx_to_connect() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nTUNNEL-BYTES")
    assert isinstance(conn.next_event(), zttp.Request)
    assert conn.next_event() is zttp.NEED_DATA
    conn.send_response(200)
    assert conn.data_to_send() == b"HTTP/1.1 200 OK\r\n\r\n"
    _assert_switched(conn)
    assert conn.trailing_data() == b"TUNNEL-BYTES"
    with pytest.raises(zttp.LocalProtocolError, match="switched protocols"):
        conn.send_data(b"x")


def test_server_hands_back_a_large_tunnel_read() -> None:
    tunnel = bytes(range(256)) * 64
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n" + tunnel)
    assert isinstance(conn.next_event(), zttp.Request)
    conn.send_response(200)
    assert conn.trailing_data() == tunnel


def test_server_refuses_framing_headers_on_a_2xx_to_connect() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError):
        conn.send_response(200, [(b"content-length", b"0")])
    assert conn.data_to_send() == b""


def test_server_keeps_http_after_a_non_2xx_to_connect() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    conn.send_response(407, [(b"content-length", b"0")])
    conn.end_message()
    conn.start_next_cycle()


def test_server_switches_protocols_after_sending_a_101() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x05hello"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    assert conn.upgrade() == b"websocket"
    conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    _assert_switched(conn)
    assert conn.trailing_data() == b"\x81\x05hello"


def test_server_refuses_a_101_to_a_request_without_an_upgrade_offer() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="a protocol the request offered"):
        conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    assert conn.data_to_send() == b""


def test_server_refuses_a_101_that_selects_no_offered_protocol() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="a protocol the request offered"):
        conn.send_response(101)
    with pytest.raises(zttp.LocalProtocolError, match="a protocol the request offered"):
        conn.send_response(101, [(b"upgrade", b"h2c"), (b"connection", b"upgrade")])
    assert conn.data_to_send() == b""


def test_server_refuses_content_length_on_a_101() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError):
        conn.send_response(101, [(b"upgrade", b"websocket"), (b"content-length", b"0")])
    assert conn.data_to_send() == b""


def test_server_refuses_to_switch_after_start_next_cycle() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    conn.start_next_cycle()
    with pytest.raises(zttp.LocalProtocolError, match="after start_next_cycle"):
        conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    assert conn.data_to_send() == b""


def test_server_does_not_read_past_an_unanswered_connect() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nGET / HTTP/1.1\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="answer the CONNECT"):
        conn.start_next_cycle()
    conn.send_response(200)
    assert conn.trailing_data() == b"GET / HTTP/1.1\r\n\r\n"


def test_client_starts_the_next_cycle_before_sending_a_connect() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com")])
    conn.data_to_send()
    conn.end_message()
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Response)
    with pytest.raises(zttp.LocalProtocolError, match="start_next_cycle"):
        conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)


def test_server_send_response_100_unlocks_a_101() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"POST /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Expect: 100-continue\r\nContent-Length: 0\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    conn.send_response(100)
    conn.end_message()
    conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_server_does_not_close_a_tunnel_it_opens_for_an_http_1_0_connect() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"CONNECT example.com:443 HTTP/1.0\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    conn.send_response(200)
    assert conn.data_to_send() == b"HTTP/1.1 200 OK\r\n\r\n"
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_server_refuses_to_switch_before_the_request_is_complete() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"POST /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Content-Length: 3\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="before the request is complete"):
        conn.send_response(101)
    assert conn.data_to_send() == b""


def test_client_rejects_a_101_without_the_upgrade_connection_option() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
    with pytest.raises(zttp.RemoteProtocolError, match="offering its protocol"):
        conn.next_event()


def test_client_accepts_a_101_upgrade_list_with_a_trailing_comma() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket,\r\nConnection: Upgrade\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_client_accepts_a_101_selecting_from_any_upgrade_field_it_sent() -> None:
    headers = [(b"host", b"example.com"), (b"connection", b"upgrade"), (b"upgrade", b"websocket"), (b"upgrade", b"h2c")]
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", headers)
    conn.data_to_send()
    conn.receive_data(SWITCHING_PROTOCOLS)
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_client_rejects_a_2xx_to_connect_before_the_request_is_complete() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", [*CONNECT_HEADERS, (b"content-length", b"3")])
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 200 Connection established\r\n\r\n")
    with pytest.raises(zttp.RemoteProtocolError, match="complete request"):
        conn.next_event()


def test_client_treats_a_lowercase_connect_as_an_ordinary_method() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"connect", b"/", b"HTTP/1.1", [(b"host", b"example.com")])
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.Data)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.NEED_DATA


def test_client_does_not_pipeline_a_connect_after_another_request() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com")])
    conn.data_to_send()
    with pytest.raises(zttp.LocalProtocolError, match="cannot be pipelined"):
        conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)
    assert conn.data_to_send() == b""


def test_client_does_not_pipeline_a_request_after_an_upgrade_request() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.end_message()
    with pytest.raises(zttp.LocalProtocolError, match="cannot be pipelined"):
        conn.send_request(b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com")])
    assert conn.data_to_send() == b""


def test_client_does_not_close_a_tunnel_opened_by_an_http_1_0_connect() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"CONNECT", b"example.com:443", b"1.0", CONNECT_HEADERS)
    assert conn.should_close() is True
    conn.receive_data(b"HTTP/1.0 200 Connection established\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL
    assert conn.should_close() is False


def test_server_combines_every_upgrade_field_of_the_offer() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    assert conn.upgrade() == b"websocket, h2c"
    conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_server_ignores_an_upgrade_offer_in_an_http_1_0_request() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /chat HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    assert conn.upgrade() is None
    with pytest.raises(zttp.LocalProtocolError, match="a protocol the request offered"):
        conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])


def test_server_refuses_a_101_without_the_upgrade_connection_option() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="a protocol the request offered"):
        conn.send_response(101, [(b"upgrade", b"websocket")])


def test_server_refuses_to_switch_after_answering_the_request() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    conn.send_response(200, [(b"content-length", b"0")])
    conn.end_message()
    conn.data_to_send()
    with pytest.raises(zttp.LocalProtocolError, match="already answered"):
        conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    assert conn.data_to_send() == b""


def test_client_does_not_send_a_connect_while_a_pipelined_response_is_owed() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    for _ in range(2):
        conn.send_request(b"GET", b"/", b"HTTP/1.1", [(b"host", b"example.com")])
        conn.end_message()
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Response)
    assert isinstance(conn.next_event(), zttp.EndOfMessage)
    conn.start_next_cycle()
    with pytest.raises(zttp.LocalProtocolError, match="cannot be pipelined"):
        conn.send_request(b"CONNECT", b"example.com:443", b"HTTP/1.1", CONNECT_HEADERS)


def test_client_rejects_an_http_1_0_101() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"HTTP/1.1", UPGRADE_HEADERS)
    conn.data_to_send()
    conn.receive_data(b"HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
    with pytest.raises(zttp.RemoteProtocolError):
        conn.next_event()


def test_client_does_not_offer_an_upgrade_in_an_http_1_0_request() -> None:
    conn = zttp.Connection(zttp.CLIENT)
    conn.send_request(b"GET", b"/chat", b"1.0", UPGRADE_HEADERS)
    conn.receive_data(SWITCHING_PROTOCOLS)
    with pytest.raises(zttp.RemoteProtocolError, match="offering its protocol"):
        conn.next_event()


def test_server_combines_an_empty_upgrade_field_with_the_rest() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: \r\nUpgrade: websocket\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    assert conn.upgrade() == b", websocket"
    conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_server_refuses_to_switch_while_an_earlier_request_is_unanswered() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nCONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    conn.start_next_cycle()
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="earlier request is unanswered"):
        conn.send_response(200)
    assert conn.data_to_send() == b""


def test_server_sends_100_continue_before_a_101_to_a_request_that_expects_it() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"POST /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Expect: 100-continue\r\nContent-Length: 0\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="100 Continue"):
        conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    conn.send_informational(100)
    conn.send_response(101, [(b"upgrade", b"websocket"), (b"connection", b"upgrade")])
    assert conn.next_event() is zttp.SWITCHED_PROTOCOL


def test_server_hands_an_upgrade_request_to_a_library_that_answers_it() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x05hello"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    assert conn.upgrade() == b"websocket"
    assert conn.trailing_data() == b"\x81\x05hello"
    assert conn.data_to_send() == b""


def test_server_hands_a_large_connect_read_to_a_library_that_answers_it() -> None:
    tunnel = bytes(range(256)) * 64
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n" + tunnel)
    assert isinstance(conn.next_event(), zttp.Request)
    assert conn.trailing_data() == tunnel


def test_server_has_no_trailing_data_for_a_plain_request() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="needs a switched connection"):
        conn.trailing_data()


def test_server_has_no_trailing_data_before_the_upgrade_request_is_complete() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"POST /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Content-Length: 3\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="needs a switched connection"):
        conn.trailing_data()


def test_server_cannot_hand_off_an_upgrade_request_it_already_answered() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    assert isinstance(conn.next_event(), zttp.Request)
    conn.send_response(426, [(b"content-length", b"0")])
    with pytest.raises(zttp.LocalProtocolError, match="needs a switched connection"):
        conn.trailing_data()


def test_server_cannot_hand_off_while_an_earlier_request_is_unanswered() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    )
    assert isinstance(conn.next_event(), zttp.Request)
    conn.start_next_cycle()
    assert isinstance(conn.next_event(), zttp.Request)
    with pytest.raises(zttp.LocalProtocolError, match="needs a switched connection"):
        conn.trailing_data()


def test_expect_continue_present() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n")
    req = conn.next_event()
    assert isinstance(req, zttp.Request)
    assert req.expect_continue is True


def test_expect_continue_absent() -> None:
    conn = zttp.Connection(zttp.SERVER)
    conn.receive_data(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
    req = conn.next_event()
    assert isinstance(req, zttp.Request)
    assert req.expect_continue is False
