from scapy.config import conf
from scapy.interfaces import NetworkInterface
from scapy.layers.inet import IP
from scapy.sendrecv import AsyncSniffer
from scapy.sessions import TCPSession
from scapy.packet import NoPayload, Packet, Raw
from scapy.layers.http import *

# # maybe?
# from scapy.layers.inet import TCP


def resolve_http_url(packet: HTTPRequest) -> str:
    # index "sublayer" using `[]`
    # Host attribute gives hostname at root of url (e.g. "uwm.edu")
    # ...and Path gives the resource path with leading "/" ("/paws")
    return (packet[HTTPRequest].Host + packet[HTTPRequest].Path).decode("utf-8")


# testing:
def dissect(packet: Packet) -> None:
    if HTTPRequest in packet:
        try:
            req: HTTPRequest = packet[HTTPRequest]
            url = resolve_http_url(req)
            print(f"-> HTTP > {packet[IP].dest}: {req.Method} {url}")
        except Exception as e:
            print(f"idek: {e}")
            raise RuntimeError("bruh")
    else:
        print(f"-> raw ether frame!: {len(packet)} bytes")
        layer = packet
        while not isinstance(layer, NoPayload):
            print(layer.name)
            for field in layer.fields_desc:
                data = layer.getfieldval(field.name)
                # i2repr gives a string that actually means something
                print(f"\t{field.name}: {field.i2repr(packet, data)}")
            layer = layer.payload
        print("--- end frame ---")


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

    def start(self):
        """start sniffer, raises if already running"""
        if self._sniffer is not None:
            raise RuntimeError("cannot start a Sniffer that is already running.")
        async_sniffer = AsyncSniffer(
            iface=self.iface,
            # TODO: handle packet parsing
            prn=lambda x: dissect(x),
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
        if self._sniffer is None:
            return
        self._sniffer.stop()
        self._sniffer = None

    def join(self) -> None:
        """join sniffer into main thread, allowing KeyboardInterrupt to stop it"""
        if self._sniffer is not None:
            self._sniffer.join()
