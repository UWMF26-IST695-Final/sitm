import subprocess
import sys
from typing import cast
import warnings

from scapy.config import conf
from scapy.interfaces import NetworkInterface
from scapy.layers.l2 import ARP, Ether
from scapy.layers.dns import DNSRR, dns_resolve
from scapy.sendrecv import srp

# ARP opcodes
ARP_WHO_HAS = 1
ARP_IS_AT = 2


# this was surprisingly confusing... see RFC 1035 sec. 3.5:
# https://www.rfc-editor.org/info/rfc1035/#section-3.5
def resolve_hostname(ip: str, timeout: float = 3.0) -> str | None:
    """Resolve an IP on the local network to it's hostname

    Args:
        ip: IP address to resolve to a hostname on the LAN
        timeout: optional timeout for DNS query. defaults to 3 seconds.

    Returns:
        Resolved hostname for IP else None if not found (or timed out)
    """
    lookup = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    try:
        ans = cast(list[DNSRR], dns_resolve(lookup, qtype="PTR"))
    except TimeoutError:
        return None
    return ans[0].rdata.decode().rstrip(".") if ans else None


def resolve_mac(
    ip: str, iface: NetworkInterface, timeout: float = 3.0, retries: int = 2
) -> str:
    """Resolve an IP to its MAC w/ a real ARP broadcast

    Args:
        ip: IPv4 address to resolve MAC address for
        iface: interface to use for resolution
        timeout: timeout period for resolution attempts
        retries: number of retries before failure

    Raises:
        RuntimeError: if MAC address could not be resolved for the given IP
    """
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip, op=ARP_WHO_HAS)
    for _ in range(retries + 1):
        answered, _ = srp(request, iface=iface, timeout=timeout, verbose=0)
        if answered:
            _, received = answered[0]
            return received[ARP].hwsrc

    raise RuntimeError(f"Could not resolve MAC for {ip} on {iface}")


def enable_ip_forwarding(enable: bool = True) -> None:
    """Toggle IPv4 forwarding so the target's traffic is relayed onward.

    If IP forwarding is not enabled, network traffic will not be able to leave the local network
    on the target machine

    Args:
        enable: True to enable forwarding , False to disable.

    Raises:
        OSError: On Linux, if `/proc/sys/net/ipv4/ip_forward` cannot be written (not root?)
        subprocess.CalledProcessError: On macOS, if the sysctl write fails (not root?)
    """
    value = "1" if enable else "0"

    if sys.platform.startswith("linux"):
        with open("/proc/sys/net/ipv4/ip_forward", "w") as fh:
            fh.write(value + "\n")

    elif sys.platform == "darwin":
        # macos; use sysctl
        subprocess.run(
            ["sysctl", "-w", f"net.inet.ip.forwarding={value}"],
            check=True,
            capture_output=True,
            text=True,
        )

    elif sys.platform in ("win32", "cygwin"):
        warnings.warn(
            "IP forwarding is not enabled by default on Windows",
            RuntimeWarning,
            stacklevel=2,
        )

    else:
        warnings.warn(
            f"{sys.platform!r} unknown, unable to determine IP forwarding state",
            RuntimeWarning,
            stacklevel=2,
        )


def get_gateway_address(iface: NetworkInterface) -> str:
    """Determine the default-gateway IP for the given interface.

    Reads scapy's routing table for the default route (0.0.0.0) bound to `iface`.

    Args:
        iface: Interface (object or name) whose default gateway to look up.

    Returns:
        The gateway's IPv4 address as a string.

    Raises:
        RuntimeError: If no default route is found for `iface`.
    """
    name = iface.name
    # returns (iface, out_ip, gateway_ip)
    gateway = conf.route.route("0.0.0.0", dev=name)[2]
    if gateway == "0.0.0.0":
        raise RuntimeError(f"Could not get default gateway for {name}")
    return gateway
