from . import arpspoof
from . import packetsniff
from . import utils


class MITM:
    def __init__(
        self,
        target: str,
        gateway: str | None = None,
        iface: NetworkInterface | None = None,
    ):
        self.target = target
        self.iface = iface if iface is not None else conf.iface
        self.gateway = gateway

    def attack(self):
        pass
        gateway = self.gateway or utils.get_gateway_address(self.iface)
