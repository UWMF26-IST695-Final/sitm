import time
from dataclasses import dataclass
from collections import defaultdict
from typing import Any, Callable

from scapy.config import conf
from scapy.interfaces import NetworkInterface
from scapy.layers.inet import IP, UDP, TCP
from scapy.sendrecv import AsyncSniffer
from scapy.sessions import TCPSession
from scapy.packet import NoPayload, Packet, Raw
from scapy.layers.http import *
from scapy.layers.dns import DNS
from .utils import *

# # maybe?
# from scapy.layers.inet import TCP


def resolve_http_url(packet: HTTPRequest) -> str:
    # index "sublayer" using `[]`
    # Host attribute gives hostname at root of url (e.g. "uwm.edu")
    # ...and Path gives the resource path with leading "/" ("/paws")
    return (packet[HTTPRequest].Host + packet[HTTPRequest].Path).decode("utf-8")


def _b_to_str(data: Any) -> str | None:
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
        return _b_to_str(name).rstrip(".")
    else:
        return name


# testing:


@dataclass
class SnifferEvent:
    protocol: str
    time: float
    src: str
    dst: str
    message: str

    def __str__(self):
        # time isn't always with the same precision or type coming from scapy
        # so we normalize it like this and use float to avoid narrowing
        timestamp = time.strftime("%H:%M:%S", time.localtime(self.time))
        # e.g. "[02:37:22] [sniffer:DNS] 10.0.9.1 > 10.0.9.10 : fonts.gstatic.com is 64.233.177.94"
        return f"[{timestamp}] [{self.protocol}] {self.src} > {self.dst} : {self.message if self.message else ''}"


# def foo_dissector(layer: Packet, dissector: Dissector) -> list[SnifferEvent]
DissectorFunc = Callable[[Packet, "Dissector"], list[SnifferEvent]]
EventResult = SnifferEvent | list[SnifferEvent] | None


def _ip_layer(layer: Packet) -> Packet | None:
    """Outermost IPv4 layer of packet"""
    pkt = layer.firstlayer()
    return pkt.getlayer(IP)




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

    def event(self, layer: Packet, protocol: str, message: str = "") -> SnifferEvent:
        # NOTE: only safe when layer has src/dst...
        ip = _ip_layer(layer)
        src: str | None = ip.src if ip is not None else None
        dst: str | None = ip.dst if ip is not None else None
        timestamp = float(layer.time)
        return SnifferEvent(
            protocol=protocol,
            time=timestamp,
            src=_hostname(src),
            dst=_hostname(dst),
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

        # TODO: remove; debugging
        fn = self._layers.get(Packet)
        if fn is None:
            return None
        res = fn(packet, self)
        return res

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


@Dissector.layer(HTTPRequest)
def dissect_http(layer: Packet, dissector: Dissector) -> list[SnifferEvent]:
    http: HTTPRequest = layer[HTTPRequest]
    url = resolve_http_url(http)
    return [
        dissector.event(
            layer,
            "HTTP",
            f"{http.Method.decode('utf-8')} {url}",
        )
    ]


@Dissector.layer(DNS)
def dissect_dns(layer: Packet, dissector: Dissector) -> list[SnifferEvent]:
    dns: DNS = layer[DNS]
    resolutions: dict[str, list[str]] = defaultdict(list)
    for record in dns.an:
        # 1=A 28=AAAA
        if record.type in (1, 28):
            name = _norm_dns_name(record.rrname)
            val = _norm_dns_name(record.rdata)
            if name and val:
                resolutions[name].append(val)
    return [
        dissector.event(
            layer,
            "DNS",
            message=f"{name} is {', '.join(vals)}",
        )
        for name, vals in resolutions.items()
    ]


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
