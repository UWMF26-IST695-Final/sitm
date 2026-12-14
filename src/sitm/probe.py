import ipaddress
from scapy.layers.l2 import ARP, Ether
from scapy.interfaces import NetworkInterface
from scapy.utils import pretty_list

from .utils import *


def _get_vendor(mac: str, long: bool = True) -> str:
    result = conf.manufdb.lookup(mac)
    i = 1 if long else 0
    if mac in result:
        return ""
    else:
        return result[i]


def _get_name(ip: str) -> str:
    return resolve_hostname(ip) or ""


class Prober:
    """Find the connected route for a given interface and probe for active hosts.

    Threaded/async; .............

    Attributes:
        iface: network interface to perform spoofing from
        timeout: timeout before accepting an unresponsive host as offline
    """

    def __init__(self, iface: NetworkInterface, timeout: float = 2.0):
        self.iface = iface
        self.timeout = timeout

    def show(self) -> None:
        request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
            pdst=self._get_subnet(), op=ARP_WHO_HAS
        )
        answered, _ = srp(request, iface=self.iface, timeout=self.timeout, verbose=0)
        host_rows = [
            (
                received.psrc,
                received.hwsrc,
                _get_name(received.psrc),
                _get_vendor(received.hwsrc),
            )
            for _, received in answered
        ]
        print(
            pretty_list(host_rows, [("IP", "MAC", "Name", "Vendor")], borders=True)
        )  # stealing this from scapy :3

    # i don't really like this but oh well
    # it's also unclear to me if route_iface is platform dep... TODO: ?
    def _get_subnet(self) -> str | None:
        # IPv4Address lets us: check that our range is valid with 'in' AND easily get a str representation to return
        local_ip = ipaddress.IPv4Address(self.iface.ip)
        # each item in conf.route.routes is a tuple like below:
        # ( [int]network, [int]mask, [str]gateway, interface, [str]output ip, metric )
        for net, mask, gateway, route_iface, _, _ in conf.route.routes:
            if route_iface != self.iface.name or gateway != "0.0.0.0":
                continue
            net = ipaddress.IPv4Network((net, mask.bit_count()), strict=False)
            if 0 < net.prefixlen < net.max_prefixlen and local_ip in net:
                return str(net)

        return None
