"""arpspoof.py: ARP Spoofing / Poisoning implementation"""

import threading
import time

from scapy.arch import get_if_hwaddr
from scapy.config import conf
from scapy.interfaces import NetworkInterface
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from .utils import *

# from scapy.sendrecv import sendp, srp


# ---relevant concepts:---
# Layers:
#     The relevant tcp/ip layers, as defined by the textbook, are the network and
#     internet layers. In this implementation, raw Ethernet packets are constructed at the
#     network layer [Ether(...)] and sent as raw frames [sendp(...)]. In a successful attack, the victim machine's traffic is re-routed to
#     the attacker over the internet layer --> MITM.
#
#     ARP messaging sits "between" the two, since it connects the network layer to the internet layer, by facilitating
#     the routing of data via IP addresses on a local network to the corresponding hardware address.
#
#     In scapy, the layer abstraction is similar, but much more granular. Any given packet can be composed of multiple "Packet" types from
#     lowest layer to highest, where each layer up is the payload of the layer below (there's more to it than that, but for brevity...).
#     They are composed using the `/` operator:
#         - raw ethernet frame: Ether(src, dst) /
#         - IP packet: IP(src, dst) /
#         - UDP payload: UDP(sport, dport) / <some data, eg. DNS>


class Spoofer:
    def __init__(
        self,
        target_ip: str,
        gateway_ip: str,
        iface: NetworkInterface | None = None,
        interval: float = 2.0,
        restore_count: int = 5,
    ) -> None:
        self.target_ip = target_ip
        self.gateway_ip = gateway_ip
        self.iface = iface if iface is not None else conf.iface
        self.interval = interval  # seconds between re-poison bursts
        self.restore_count = (
            restore_count  # number of restoration packets sent when stopping
        )

        # resolve targets
        self.attacker_mac = get_if_hwaddr(self.iface)
        self.victim_mac = resolve_mac(self.target_ip, self.iface)
        self.gateway_mac = resolve_mac(self.gateway_ip, self.iface)

    def poison(self, target_ip: str, target_mac: str, spoofed_ip: str) -> Packet:
        # builds a raw ethernet frame with an ARP "is-at" (op) payload
        # psrc= src protocol addr (IP addr)
        # hwsrc= src hardware addr (MAC addr) .. the rest are self-explanatory
        return Ether(src=self.attacker_mac, dst=target_mac) / ARP(
            op=ARP_IS_AT,
            psrc=spoofed_ip,
            hwsrc=self.attacker_mac,
            pdst=target_ip,
            hwdst=target_mac,
        )

    def restore(
        self, target_ip: str, target_mac: str, real_ip: str, real_mac: str
    ) -> Packet:
        # functions the same as `posion`
        # restores arp cache to normal
        return Ether(src=real_mac, dst=target_mac) / ARP(
            op=ARP_IS_AT,
            psrc=real_ip,
            hwsrc=real_mac,
            pdst=target_ip,
            hwdst=target_mac,
        )

    def _run(self) -> None:
        victim_frame = self.poison(self.target_ip, self.victim_mac, self.gateway_ip)
        gateway_frame = self.poison(self.gateway_ip, self.gateway_mac, self.target_ip)

        # TODO: impl
        # loop until stopped, sleeping `self.interval` on each iteration
        # loop must be thread aware and stop gracefully when it's thread is stopped

    def start(self) -> None:
        """Begin poisoning both directions in a background thread."""
        # TODO: impl
        # spawn a thread or raise if one is running
        # thread should gracefully exit with the tool's main thread

    def stop(self) -> None:
        """Stop poisoning and restore both caches to their real mappings."""
        # TODO: impl
        # signal poisoning loop to stop, join back into main thread
        # restore true ARP cache on victim machine (following restore_count)
