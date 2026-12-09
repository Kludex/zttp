from __future__ import annotations

from zttp._zttp import (
    CLIENT,
    CONNECTION_CLOSED,
    HTTP1,
    HTTP2,
    HTTP3,
    NEED_DATA,
    SERVER,
    SWITCHED_PROTOCOL,
    Connection,
    ConnectionClosed,
    Data,
    EndOfMessage,
    GoAway,
    H1Connection,
    H2Connection,
    H3Connection,
    HeaderBlock,
    LocalProtocolError,
    NeedData,
    Ping,
    ProtocolError,
    RemoteProtocolError,
    Request,
    Response,
    RstStream,
    Settings,
    Stream,
    StreamLimitError,
    SwitchedProtocol,
    WindowUpdate,
    parse_datagram_header,
)
from zttp.config import QuicTransportParameters, SessionResumption, TlsCredentials
from zttp.endpoint import ConnectionIDFactory, QuicEndpoint
from zttp.error_codes import H2ErrorCode
from zttp.results import CloseInfo, DatagramHeader, LocalConnectionId, OutboundDatagram, SessionTicket
from zttp.settings import H2Settings

H1Event = Request | Response | Data | EndOfMessage | NeedData | ConnectionClosed | SwitchedProtocol
H2Event = Request | Response | Data | EndOfMessage | RstStream | GoAway | Settings | Ping | WindowUpdate | NeedData
H3Event = Request | Response | Data | EndOfMessage | RstStream | GoAway | Settings | NeedData | ConnectionClosed

Event = (
    Request
    | Response
    | Data
    | EndOfMessage
    | RstStream
    | GoAway
    | Settings
    | Ping
    | WindowUpdate
    | NeedData
    | ConnectionClosed
    | SwitchedProtocol
)

__all__ = [
    "CLIENT",
    "CONNECTION_CLOSED",
    "SERVER",
    "HTTP1",
    "HTTP2",
    "HTTP3",
    "NEED_DATA",
    "SWITCHED_PROTOCOL",
    "CloseInfo",
    "Connection",
    "ConnectionClosed",
    "ConnectionIDFactory",
    "Data",
    "DatagramHeader",
    "EndOfMessage",
    "Event",
    "GoAway",
    "H1Event",
    "H2Event",
    "H3Event",
    "HeaderBlock",
    "H2ErrorCode",
    "H2Settings",
    "H1Connection",
    "H2Connection",
    "H3Connection",
    "LocalConnectionId",
    "LocalProtocolError",
    "OutboundDatagram",
    "NeedData",
    "Ping",
    "ProtocolError",
    "QuicEndpoint",
    "QuicTransportParameters",
    "RemoteProtocolError",
    "Request",
    "Response",
    "RstStream",
    "SessionResumption",
    "SessionTicket",
    "Settings",
    "Stream",
    "StreamLimitError",
    "SwitchedProtocol",
    "TlsCredentials",
    "WindowUpdate",
    "parse_datagram_header",
]
