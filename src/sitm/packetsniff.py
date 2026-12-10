import time
from dataclasses import dataclass
from collections import defaultdict
from typing import Any

from scapy.config import conf
from scapy.interfaces import NetworkInterface
from scapy.layers.inet import IP
from scapy.sendrecv import AsyncSniffer
from scapy.sessions import TCPSession
from scapy.packet import NoPayload, Packet, Raw
from scapy.layers.http import *
from scapy.layers.dns import DNS

# # maybe?
# from scapy.layers.inet import TCP


def resolve_http_url(packet: HTTPRequest) -> str:
    # index "sublayer" using `[]`
    # Host attribute gives hostname at root of url (e.g. "uwm.edu")
    # ...and Path gives the resource path with leading "/" ("/paws")
    return (packet[HTTPRequest].Host + packet[HTTPRequest].Path).decode("utf-8")


def b_to_str(data: Any) -> str | None:
    if data is None:
        return None
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8")
    return str(data).strip()


def dns_field_str(record: str | None):
    if record:
        return b_to_str(record).rstrip(".")
    else:
        return record


# testing:
def dissect(packet: Packet) -> list[SnifferEvent]:
    # NOTE: this is only temporary
    if IP not in packet:
        return [
            SnifferEvent(
                protocol="???",
                time=float(packet.time),
                src="?.?.?.?",
                dst="?.?.?.?",
                message="[WIP]",
            )
        ]

    ip: IP = packet[IP]
    if HTTPRequest in packet:
        http: HTTPRequest = packet[HTTPRequest]
        url = resolve_http_url(http)
        return [
            SnifferEvent(
                protocol="HTTP",
                time=float(packet.time),
                src=ip.src,
                dst=ip.dst,
                message=f"{http.Method.decode('utf-8')} {url}",
            )
        ]
    elif DNS in packet:
        dns: DNS = packet[DNS]
        resolutions: dict[str, list[str]] = defaultdict(list)
        for record in dns.an:
            # 1=A 28=AAAA
            if record.type in (1, 28):
                name = dns_field_str(record.rrname)
                val = dns_field_str(record.rdata)
                if name and val:
                    resolutions[name].append(val)
        return [
            SnifferEvent(
                "DNS",
                float(packet.time),
                src=ip.src,
                dst=ip.dst,
                message=f"{name} is {', '.join(vals)}",
            )
            for name, vals in resolutions.items()
        ]
    else:
        return []
    # else:
    #     print(f"-> raw ether frame!: {len(packet)} bytes")
    #     layer = packet
    #     while not isinstance(layer, NoPayload):
    #         print(layer.name)
    #         for field in layer.fields_desc:
    #             data = layer.getfieldval(field.name)
    #             # i2repr gives a string that actually means something
    #             print(f"\t{field.name}: {field.i2repr(packet, data)}")
    #         layer = layer.payload
    #     print("--- end frame ---")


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
        return f"[{timestamp}] [sniffer:{self.protocol}] {self.src} > {self.dst} : {self.message if self.message else ''}"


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

    def _test_prn(self, pkt: Packet):
        results = dissect(pkt)
        for event in results:
            print(event)

    def start(self):
        """start sniffer, raises if already running"""
        if self._sniffer is not None:
            raise RuntimeError("cannot start a Sniffer that is already running.")
        async_sniffer = AsyncSniffer(
            iface=self.iface,
            # TODO: handle packet parsing
            prn=self._test_prn,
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
