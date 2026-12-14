import binascii
import time
from dataclasses import dataclass, field
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from scapy.config import conf
from scapy.interfaces import NetworkInterface
from scapy.layers.inet import IP, UDP, TCP
from scapy.sendrecv import AsyncSniffer
from scapy.sessions import TCPSession
from scapy.packet import Packet
from scapy.layers.http import *
from scapy.layers.dns import DNS, dnstypes
from .utils import *

# # maybe?
# from scapy.layers.inet import TCP


def _field_str(data: Any) -> str | None:
    """converts scapy packet field to readable text and strips whitespace

    Args:
        data: scapy field to convert.

    Returns:
        Readable string containing field from argument.
    """
    if data is None:
        return None
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", "replace")
    return str(data).strip() or None


def _norm_dns_name(name: Any):
    """converts DNS name field to readable text and strips trailing '.' chars from the name

    Args:
        name: DNS name field to convert.

    Returns:
        Readable string containing name from argument.
    """
    if name:
        return _field_str(name).rstrip(".")
    else:
        return name


@dataclass
class SnifferEvent:
    protocol: str
    time: float
    src: str
    dst: str
    message: str
    # internal fields
    fields: dict[str, Any] = field(default_factory=dict)

    def __str__(self):
        """event output for printing.

        e.g. '[02:37:22] [sniffer:DNS] 10.0.9.1 > 10.0.9.10 : fonts.gstatic.com is 64.233.177.94'
        """
        # time isn't always with the same precision or type coming from scapy
        # so we normalize it like this and use float to avoid narrowing
        timestamp = time.strftime("%H:%M:%S", time.localtime(self.time))

        ret = f"[{timestamp}] [{self.protocol}] {self.src} "
        # don't show dst when not present
        if self.dst:
            ret += f"> {self.dst} "
        if self.message:
            ret += self.message
        return ret


# def foo_dissector(layer: Packet, dissector: Dissector) -> list[SnifferEvent]
DissectorFunc = Callable[[Packet, "Dissector"], list[SnifferEvent]]
EventResult = SnifferEvent | list[SnifferEvent] | None


def _ip_layer(layer: Packet) -> Packet | None:
    """Outermost IPv4 layer of packet"""
    pkt = layer.firstlayer()
    return pkt.getlayer(IP)


def _transport_layer(layer: Packet) -> Packet | None:
    """TCP or UDP payload within the IP layer of a packet."""
    ip = _ip_layer(layer)
    transport = ip.payload if ip is not None else None
    return transport if isinstance(transport, (TCP, UDP)) else None


def _ends(layer: Packet) -> dict[str, Any]:
    """(ends of the packet) src/dst fields for packets from network layer to transport"""
    eth = layer.firstlayer().getlayer(Ether)
    ip = _ip_layer(layer)
    transport = _transport_layer(layer)
    return {
        "src_ip": ip.src if ip is not None else None,
        "dst_ip": ip.dst if ip is not None else None,
        "src_mac": eth.src if eth is not None else None,
        "dst_mac": eth.dst if eth is not None else None,
        "sport": transport.sport if transport is not None else None,
        "dport": transport.dport if transport is not None else None,
    }


class Dissector:
    # NOTE: what if multiple stages to processing dissector layers
    _layers: dict[type, DissectorFunc] = {}

    # NOTE: ignores if we actually want to use the last registered item... and pushses duplicate layers back
    @classmethod  # "static"
    def layer(
        cls, layer_t: type, *, enabled: bool = True
    ) -> Callable[[DissectorFunc], DissectorFunc]:
        """decorator to add a layer; adds decorated function to dissector with layer type as the key"""

        def wrapper(fn: DissectorFunc) -> DissectorFunc:
            if enabled:
                cls._layers[layer_t] = fn
            return fn

        return wrapper

    def __init__(self):
        # TODO: fix typing
        self._dissectors: dict[Any, Callable] = {}

    def event(
        self,
        layer: Packet,
        protocol: str,
        message: str = "",
        dst: str | None = None,
        **kwargs: Any,
    ) -> SnifferEvent:
        fields = {**kwargs, **_ends(layer)}
        timestamp = float(layer.firstlayer().time)
        return SnifferEvent(
            protocol=protocol,
            time=timestamp,
            src=fields["src_ip"] or "?",
            dst=dst if dst is not None else fields["dst_ip"] or "?",
            message=message,
        )

    def dissect(self, packet: Packet) -> list[SnifferEvent] | None:
        payloads = list(packet.iterpayloads())
        # walk through the packet bottom up until we find a suitible dissector
        for layer in reversed(payloads):
            # __mro__ gives a tuple of superclasses
            for t in type(layer).__mro__:
                if t is Packet:
                    break
                fn = self._layers.get(t)
                if fn is not None:
                    res = fn(layer, self)
                    if res is not None:
                        return res
        return None

    def __call__(self, packet: Packet) -> str | None:
        """fun python magic! makes dissector instance callable for use with sniffer's print callback"""
        events = self.dissect(packet)
        if not events:
            return None

        return "\n".join([str(e) for e in events])


# take the form of:
# @Dissector.layer(<layer>)
# def dissect_<layer>(layer: Packet, dissector: Dissector) -> list[SnifferEvent]


@Dissector.layer(Packet, enabled=False)
def dissect_generic(layer: Packet, dissector: Dissector) -> list[SnifferEvent]:
    return [dissector.event(layer, "???", layer.summary())]


def _http_credentials(layer: HTTPRequest) -> list[tuple[str, str, str]] | None:
    """parses auth header and returns (auth type, user, passw)"""
    found: list[tuple[str, str, str]] = []
    auth_header = layer.Authorization
    # basic header "Basic dBacEfDjpmE" (scheme, ws, data)
    if auth_header:
        # scheme = b"Basic"  separator = b" "  data = b"dBacEfDjpmE"
        scheme, _, data = bytes(auth_header).partition(b" ")
        # NOTE: does not handle garbage data or alternate auth types...
        if scheme.lower() == b"basic" and data:
            try:
                decoded = base64.b64decode(data, validate=True).decode(
                    "utf-8", "replace"
                )
            except binascii.Error:
                decoded = ""
            # RFC 7617 (user:pass)
            if ":" in decoded:
                user, _, passw = decoded.partition(":")
                found.append(("basic", user, passw))
    return found or None


@Dissector.layer(HTTPRequest)
def dissect_http(layer: Packet, dissector: Dissector) -> list[SnifferEvent]:
    http: HTTPRequest = layer[HTTPRequest]
    method = _field_str(http.Method)
    path = _field_str(http.Path)
    if not method or not path:
        return []

    host = _field_str(http.Host) or _ends(layer)["dst_ip"] or "?"
    url = host + path

    creds = _http_credentials(http)
    has_basic_auth = creds is not None and any(t == "basic" for t, _, _ in creds)

    message = f"{method} {url}"
    if has_basic_auth:
        message += " (Basic credentials sent in cleartext)"

    events = [
        dissector.event(
            layer,
            "HTTP",
            message,
            dst="",
            method=method,
            host=host,
            url=url,
            user_agent=_field_str(layer.User_Agent),
        )
    ]

    if creds:
        out = " ".join(f"basic {field}:{value}" for _, field, value in creds)
        events.append(
            dissector.event(
                layer,
                "CREDENTIALS!",
                f"HTTP {host} {out}",
                host=host,
                creds=creds,
                dst="",
            )
        )

    return events


def _dns_answer(
    layer: Packet,
    ds: Dissector,
    protocol: str,
    resolved: dict[str, list[str]],
    **kwargs: Any,
) -> list[SnifferEvent]:
    return [
        ds.event(layer, protocol, f": {name} is {', '.join(vals)}", **kwargs)
        for name, vals in resolved.items()
    ]


def dissect_mdns(
    layer: Packet, dissector: Dissector, resolved: dict[str, list[str]]
) -> list[SnifferEvent]:
    events = []
    qd = layer.qd or []  # so we don't loop over nothing and crash :(
    for query in qd:
        qname = _norm_dns_name(query.qname)
        qtype = dnstypes.get(query.qtype, query.qtype)
        events.append(dissector.event(layer, "MDNS", f": {qtype} query for {qname}"))
    return events + _dns_answer(layer, dissector, "MDNS", resolved, dst="")


@Dissector.layer(DNS)
def dissect_dns(layer: Packet, dissector: Dissector) -> list[SnifferEvent]:
    dns: DNS = layer[DNS]
    resolved: dict[str, list[str]] = defaultdict(list)
    ends = _ends(layer)
    for record in dns.an:
        # 1=A 28=AAAA
        if record.type in (1, 28):
            name = _norm_dns_name(record.rrname)
            val = _norm_dns_name(record.rdata)
            if name and val:
                resolved[name].append(val)

    if ends["sport"] == ends["dport"] == 5353:
        return dissect_mdns(layer, dissector, resolved)

    return _dns_answer(layer, dissector, "DNS", resolved)


class Sniffer:
    """Wrapper for `scapy.sendrecv.AsyncSniffer` which uses a TCPSession to prevent segmenting of TCP data.

    Attributes:
        iface: network interface to sniff packets on
        filter: bpf formatted filter string for sniffer output
    """

    def __init__(
        self, iface: NetworkInterface | None = None, bpf_filter: str | None = None
    ) -> None:
        """Initialize Sniffer.

        Args:
            bpf_filter: string to set as filter attribute of Sniffer
        """
        self.iface = iface if iface is not None else conf.iface
        self._sniffer: AsyncSniffer | None = None
        self.filter = bpf_filter
        self._dissector = Dissector()

    def start(self):
        """start sniffer, raises if already running"""
        if self._sniffer is not None:
            raise RuntimeError("cannot start a Sniffer that is already running.")
        async_sniffer = AsyncSniffer(
            iface=self.iface,
            prn=self._dissector,
            # TODO: is there a more flexible way to do this?
            filter=self.filter,
            store=False,
            session=TCPSession,
        )
        # not needed but narrowing the type w/ a local stops pycharm's inspector
        # from yelling at us
        async_sniffer.start()
        self._sniffer = async_sniffer

    def stop(self) -> None:
        """stop sniffer, do nothing if not running"""
        if self._sniffer is None or not self._sniffer.running:
            return
        self._sniffer.stop()
        self._sniffer = None

    def join(self) -> None:
        """join sniffer into main thread, allowing KeyboardInterrupt to stop it"""
        if self._sniffer is not None:
            self._sniffer.join()
