---
icon: lucide/file-text
---

# HTTP/1.1

HTTP/1.1 is the default protocol: `zttp.Connection(zttp.SERVER)` with no
`protocol=` argument speaks it. This page covers both directions - reading
messages off the wire with `receive_event` + `next_event`, and writing them back
with the send API.

## Reading

Pass each socket read to `receive_event(data)`. It feeds the bytes and returns
the first event they make available, or `NEED_DATA`. Continue with
`next_event()` to drain any additional events:

```python
import zttp


def events_from(conn: zttp.H1Connection, data: bytes):
    event = conn.receive_event(data)
    while event is not zttp.NEED_DATA:
        yield event
        if event is zttp.SWITCHED_PROTOCOL:
            return
        event = conn.next_event()
```

Use this combined call in an HTTP/1.1 event loop. The separate
`receive_data()` and `next_event()` calls remain available when you need to feed
and pull at different times.

### Request completion

When framing proves a request has no body, the `Request` arrives with
`end_stream=True` and is already complete. No separate `EndOfMessage` follows.
Requests with a content-length or chunked body have `end_stream=False`; consume
their `Data` events through `EndOfMessage` as usual. Chunked requests retain the
terminal event even when their decoded body is empty because trailers may be
present.

### Bodies

A body shows up as one or more `Data` events between the head and `EndOfMessage`.
You concatenate them yourself, which means **you decide** whether to buffer the
whole body or stream it.

Accumulate into a `bytearray`, not `b""`. Appending to `bytes` reallocates the
whole buffer on every `Data` event (quadratic); a `bytearray` grows in place.

```python
import zttp

conn = zttp.Connection(zttp.SERVER)
conn.receive_data(
    b"POST / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Content-Length: 11\r\n"
    b"\r\n"
    b"hello world"
)

body = bytearray()
while True:
    event = conn.next_event()
    if isinstance(event, zttp.Data):
        body += event.data
    elif isinstance(event, zttp.EndOfMessage):
        break
    elif event is zttp.NEED_DATA:
        break

print(bytes(body))
#> b'hello world'
```

!!! tip
    Each `Data` event owns a real, immutable `bytes` object, so it's safe to
    keep. For qualifying HTTP/1 body spans, zttp may reuse the exact `bytes`
    passed to `receive_data()` or `receive_event()`; other paths copy out of the
    parse buffer. You're never handed a view that a later feed will overwrite.

### Partial data

This is the whole point of sans-IO: the parser doesn't care how the bytes are
split. Feed it a trickle and it resumes mid-anything: mid-header, mid-body,
mid-chunk. Half a header line isn't a complete event, so you get `NEED_DATA`. No
error, no lost state. Just feed the rest.

```python
conn = zttp.Connection(zttp.SERVER)

conn.receive_data(b"GET / HTTP/1.1\r\nHo")
assert conn.next_event() is zttp.NEED_DATA

conn.receive_data(b"st: example.com\r\n\r\n")
request = conn.next_event()
print(request.headers)
#> [(b'Host', b'example.com')]
```

### Headers

HTTP/1 request and response headers are an immutable `HeaderBlock`. It preserves
wire order and duplicate fields, supports `len()`, integer indexing, slicing,
and iteration, and owns its bytes, so it remains valid after the connection
advances:

```python
request.headers[0]                 # (b"Host", b"example.com")
request.headers.get(b"host")      # b"example.com" (case-insensitive)
request.headers.getall(b"x-tag")  # every matching value, in wire order
list(request.headers)              # materialize all (name, value) pairs
```

Prefer `get()` / `getall()` when you only need selected fields. zttp keeps the
block packed until accessed, avoiding a Python bytes object and tuple for every
header. Use `to_list()` when an integration specifically needs a mutable list.
`EndOfMessage.trailers` is unaffected and remains a plain list of `(name, value)`
pairs.

### Chunked transfer encoding

You don't do anything special for `Transfer-Encoding: chunked`. zttp decodes the
chunks for you and emits the decoded body as `Data` events, exactly like a
fixed-length body. The chunk framing on the wire is `<size>\r\n<data>\r\n`,
ending with a `0` chunk; you never see it, you get the decoded `hello world`:

```python
conn = zttp.Connection(zttp.SERVER)
conn.receive_data(
    b"POST / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
    b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
)

body = bytearray()
while True:
    event = conn.next_event()
    if isinstance(event, zttp.Data):
        body += event.data
    elif isinstance(event, zttp.EndOfMessage):
        break
    elif event is zttp.NEED_DATA:
        break

print(bytes(body))
#> b'hello world'
```

### Trailers

A chunked body can carry trailer headers after the final chunk. They arrive on
the `EndOfMessage` event:

```python
conn = zttp.Connection(zttp.SERVER)
conn.receive_data(
    b"POST / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
    b"3\r\nabc\r\n"
    b"0\r\n"
    b"X-Checksum: 900150983cd24fb0\r\n"
    b"\r\n"
)

conn.next_event()  # Request
conn.next_event()  # Data b'abc'
end = conn.next_event()
print(end.trailers)
#> [(b'X-Checksum', b'900150983cd24fb0')]
```

### A reusable drain helper

In practice you'll want a small helper that pulls events until it needs more
data. Here's one, used by the examples that follow:

```python
import zttp


def events(conn):
    """Yield every complete event currently available."""
    while True:
        event = conn.next_event()
        if event is zttp.NEED_DATA:
            return
        yield event
        if event is zttp.SWITCHED_PROTOCOL:
            return
        if isinstance(event, zttp.EndOfMessage) or (isinstance(event, zttp.Request) and event.end_stream):
            return
```

Then a request handler reads naturally:

```python
for event in events(conn):
    match event:
        case zttp.Request(method=method, target=target):
            ...
        case zttp.Data(data=chunk):
            ...
        case zttp.EndOfMessage():
            ...
```

### Bodyless responses (client)

Some responses have **no body no matter what their headers say**: the response to
a `HEAD` request, and any `1xx` / `204` / `304`. A `HEAD` response, for instance,
carries the `Content-Length` the `GET` *would* have had, but sends no bytes.

You don't track this. Because you sent the request through the same connection, it
remembers the method and frames the response correctly on its own. The connection
saw the `HEAD`, so it yields `EndOfMessage` straight after the head instead of
waiting for 1234 body bytes that never come (using the `events` helper above):

```python
import zttp

conn = zttp.Connection(zttp.CLIENT)
conn.send_request(b"HEAD", b"/", b"1.1", [(b"Host", b"example.com")])
conn.data_to_send()
conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n")

print([type(e).__name__ for e in events(conn)])
#> ['Response', 'EndOfMessage']
```

## Sending

The read side turns bytes into events. The **write side** does the reverse: you
describe a message, and zttp gives you the bytes to put on the wire. It frames the
body for you (Content-Length or chunked) and refuses to serialize anything that
would corrupt the wire.

There are four building blocks, plus one call to collect the output:

* `send_request(method, target, version, headers)`: a request head.
* `send_response(status, headers=None)`: a response head.
* `send_data(data)`: a run of body bytes.
* `end_message(trailers=None)`: finish the message.
* `data_to_send()`: take and clear the bytes produced so far.

These same four building blocks carry over to HTTP/2: there, you call them on a
[`Stream`](http2.md) instead of the connection, because one connection carries
many at once.

### A response

As a **server**, you answer a request. The head is just the status code plus the
headers as a list of `(name, value)` byte pairs - the reason phrase is derived
from the status and the version is `1.1`, so you pass neither. With a
`Content-Length` the body bytes pass straight through. `end_message` marks the
message complete, and `data_to_send` hands you the serialized bytes and clears
the buffer, ready for the next message:

```python title="respond.py"
import zttp

conn = zttp.Connection(zttp.SERVER)

conn.send_response(
    200,
    [(b"Content-Type", b"text/plain"), (b"Content-Length", b"5")],
)
conn.send_data(b"hello")
conn.end_message()

print(conn.data_to_send())
#> b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello'
```

### A request

As a **client**, you build a request the same way:

```python
import zttp

conn = zttp.Connection(zttp.CLIENT)
conn.send_request(b"GET", b"/", b"1.1", [(b"Host", b"example.com")])
conn.end_message()

print(conn.data_to_send())
#> b'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'
```

### Chunked output

Declare `Transfer-Encoding: chunked` in the head, and every `send_data` is
chunk-framed for you, so you can stream a body of unknown length. Trailers go on
`end_message`; they're only emitted for a chunked body:

```python
import zttp

conn = zttp.Connection(zttp.SERVER)
conn.send_response(200, [(b"Transfer-Encoding", b"chunked")])
conn.send_data(b"Wiki")
conn.send_data(b"pedia")
conn.end_message([(b"X-Checksum", b"abc")])

print(conn.data_to_send())
#> b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: abc\r\n\r\n'
```

### Bodyless responses

Some responses have no body no matter what (a `204`, a `304`, the reply to a
`HEAD`). You don't flag this: zttp derives it from the response status and the
request method it parsed, so the framing stays correct on its own:

```python
conn.send_response(204)
conn.end_message()
print(conn.data_to_send())
#> b'HTTP/1.1 204 No Content\r\n\r\n'
```

A `HEAD` response is the subtle case: it carries the `Content-Length` the `GET`
would have, but no bytes. Because the connection remembers the request was a
`HEAD`, `send_data` is refused and no body is framed, so you don't track it.

### It holds you to the Content-Length

When you declare a `Content-Length`, zttp counts the body bytes you send against
it. Sending more than you promised, or ending the message with bytes still owed,
is refused: either would put a malformed message on the wire:

```python
import zttp

conn = zttp.Connection(zttp.SERVER)
conn.send_response(200, [(b"Content-Length", b"5")])
conn.send_data(b"too long")
#> zttp.LocalProtocolError: sent more body than the declared Content-Length
```

For a body of unknown length, use `Transfer-Encoding: chunked` instead: then
`send_data` frames each run for you and there's nothing to count.

### It won't let you split the response

zttp validates everything it serializes. A `\r\n` smuggled into a header value,
reason phrase, or target (the classic response-splitting trick) is refused:

```python
import zttp

conn = zttp.Connection(zttp.SERVER)
conn.send_response(200, [(b"X-Evil", b"a\r\nInjected: yes")])
#> zttp.LocalProtocolError: invalid field: a header/method/target/version/reason was malformed or contained CR/LF/control bytes
```

!!! info "Local vs Remote"
    Misusing the send API raises `LocalProtocolError`: *you* did something wrong.
    Malformed bytes from the peer raise `RemoteProtocolError`. See
    [Errors](errors.md).

## Switching protocols

Two responses take the connection away from HTTP/1.1: a `2xx` to a `CONNECT`
request, which turns it into a tunnel, and `101 Switching Protocols`, which hands it
to the protocol the request asked for, such as WebSocket. After either one, the
bytes on the connection belong to the new protocol.

### A `CONNECT` tunnel (client)

```python
import zttp

conn = zttp.Connection(zttp.CLIENT)
conn.send_request(b"CONNECT", b"example.com:443", b"1.1", [(b"Host", b"example.com:443")])
conn.data_to_send()
conn.receive_data(b"HTTP/1.1 200 Connection established\r\n\r\nTUNNEL-BYTES")

print(conn.next_event().status_code)
print(conn.next_event())
print(conn.next_event() is zttp.SWITCHED_PROTOCOL)
print(conn.trailing_data())
#> 200
#> EndOfMessage(trailers=[])
#> True
#> b'TUNNEL-BYTES'
```

After the `Response` and its `EndOfMessage`, `next_event()` returns
`zttp.SWITCHED_PROTOCOL`, every time. `trailing_data()` hands back the bytes that
arrived after the head, here the start of the TLS handshake to `example.com`. Pass
them to the new protocol and read the rest from the transport yourself.

A `2xx` to `CONNECT` has no body, so its `Content-Length` and `Transfer-Encoding`
are ignored (RFC 9110 9.3.6). Any other status, such as `407 Proxy Authentication
Required`, is an ordinary response, and the connection stays HTTP/1.1.

!!! note "Not related to HTTP trailers"
    `trailing_data()` returns raw bytes of the new protocol. Trailer fields of a
    chunked message arrive on `EndOfMessage.trailers`.

### A `101` upgrade (client)

```python
import zttp

conn = zttp.Connection(zttp.CLIENT)
conn.send_request(
    b"GET",
    b"/chat",
    b"1.1",
    [(b"Host", b"example.com"), (b"Connection", b"Upgrade"), (b"Upgrade", b"websocket, h2c")],
)
conn.data_to_send()
conn.receive_data(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x05hello")

response = conn.next_event()
print(response.headers.get(b"upgrade"))
print(conn.next_event())
print(conn.next_event() is zttp.SWITCHED_PROTOCOL)
print(conn.trailing_data())
#> b'websocket'
#> EndOfMessage(trailers=[])
#> True
#> b'\x81\x05hello'
```

The `Upgrade` header of the `101` says which offered protocol the server picked.

### A `101` upgrade (server)

```python
import zttp

conn = zttp.Connection(zttp.SERVER)
conn.receive_data(
    b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    b"\x81\x05hello"
)
conn.next_event()

print(conn.upgrade())
conn.send_response(101, [(b"Upgrade", b"websocket"), (b"Connection", b"Upgrade")])
print(conn.data_to_send())
print(conn.next_event() is zttp.SWITCHED_PROTOCOL)
print(conn.trailing_data())
#> b'websocket'
#> b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'
#> True
#> b'\x81\x05hello'
```

On the server, the connection switches when you send the `101`, or a `2xx` to a
`CONNECT`. Write `data_to_send()` to the transport before anything from the new
protocol. Bytes the client sent early are still waiting in `trailing_data()`.

Answer the request before you call `start_next_cycle()`: once the next cycle has
started, the connection can no longer switch.

### Letting another library answer (server)

A WebSocket library usually sends the `101` itself, after your application accepts
the connection. Then zttp doesn't switch: once the upgrade request is complete, take
the bytes that followed it and give the connection to that library.

```python
import zttp

conn = zttp.Connection(zttp.SERVER)
conn.receive_data(
    b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    b"\x81\x05hello"
)
request = conn.next_event()

print(conn.upgrade())
print(conn.trailing_data())
#> b'websocket'
#> b'\x81\x05hello'
```

`trailing_data()` works this way on a server once a complete `Upgrade` or `CONNECT`
request has been read, and it is the only unanswered request. It changes nothing:
write any pending `data_to_send()`, stop using the connection, and pass the request
and these bytes to the library.

### What zttp enforces

| Rule | Why |
| --- | --- |
| A switch needs a complete request that hasn't been answered yet, with no earlier request still unanswered. A `101` must also carry `Connection: upgrade` and an `Upgrade` header naming only protocols the request offered. The client raises `RemoteProtocolError` otherwise, and the server refuses to send it. A server also refuses to send a `101` before `100 Continue` when the request expects one. | A `101` nobody asked for, one that picks a protocol the client can't speak, or one that arrives mid-body would make the peers disagree about what the bytes mean. |
| An `Upgrade` offer in an HTTP/1.0 request is ignored, so `upgrade()` returns `None`. | RFC 9110 7.8 requires it: HTTP/1.0 has no `101`. |
| A `CONNECT` or upgrade request can't be pipelined with other requests, and a client sends one only at the start of a cycle. A server can't start the next cycle while a `CONNECT` is unanswered. | Whatever follows a switch belongs to the new protocol, so a pipelined request would be sent into the tunnel, and tunnel bytes would be parsed as the next request. |
| A server can't switch before it has read the whole request. | Unread body bytes would be handed to the new protocol. |
| A server won't send `Content-Length` or `Transfer-Encoding` on a `101` or a `2xx` to `CONNECT`. | Neither response has a body (RFC 9110 8.6, 9.3.6). |
| After the switch, `receive_data()`, `start_next_cycle()` and every `send_*` method raise `LocalProtocolError`. | Bytes fed to zttp would be buffered behind a parser that no longer reads them, and HTTP/1.1 output would corrupt the new protocol. |

!!! warning "Stop your read loop at `SWITCHED_PROTOCOL`"
    `next_event()` returns `SWITCHED_PROTOCOL` on every call after the switch, so a
    loop that only waits for `NEED_DATA` never ends.

!!! warning "Call `trailing_data()` before you read from the transport"
    Bytes that arrived in the same read as the head are already inside zttp. If
    you skip `trailing_data()`, the new protocol loses its first bytes.

!!! info "The peer closing is the transport's to report"
    `trailing_data()` carries bytes, not EOF. A read loop that only reads after
    `NEED_DATA` never passes EOF to zttp before the switch, because the switching
    head is followed by `EndOfMessage` and `SWITCHED_PROTOCOL` without another read.
    If your transport reports a close separately, as asyncio's `eof_received()`
    does, pass that close to the new protocol yourself.

## Where to go next

* [HTTP/2](http2.md): the same four building blocks, multiplexed across streams.
* [Errors](errors.md): what zttp rejects, and why.
* [Architecture](../architecture.md): how the sans-IO core fits together.
