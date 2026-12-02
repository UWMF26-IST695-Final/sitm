"""Main entrypoint for sitm CLI. Handles arguemnt parsing and initializing the utility"""

import logging
import sys
from scapy.config import conf
from scapy.interfaces import IFACES, NetworkInterface
from scapy.interfaces import resolve_iface

from .arpspoof import Spoofer


def print_ifaces() -> None:
    print(IFACES)


def test_spoof(iface_name: str, target_ip: str, gateway_ip: str) -> None:
    iface: NetworkInterface
    try:
        iface = resolve_iface(iface_name)
    except ValueError as e:
        print(e)
        sys.exit(1)
    spoofer = Spoofer(target_ip, gateway_ip, iface)
    spoofer.start()
    _ = input("Press any key to stop spoofing")
    spoofer.stop()


# TODO: remove
def test_spoof_using_conf(iface_name: str, target_ip: str, gateway_ip: str) -> None:
    iface: NetworkInterface
    try:
        iface = resolve_iface(iface_name)
    except ValueError as e:
        print(e)
        sys.exit(1)
    conf.iface = iface
    spoofer = Spoofer(target_ip, gateway_ip)
    spoofer.start()
    _ = input("Press any key to stop spoofing")
    spoofer.stop()


def main() -> None:
    # Silence scapy's progress output and non-error log messages
    conf.verb = 0
    logging.getLogger("scapy").setLevel(logging.ERROR)
    # TODO: use argparse or click to properly handle cmdline args
    # temporary solution to argument parsing
    argc = len(sys.argv)
    if argc == 1 or sys.argv[1] in ["--help", "-h"]:
        print("(s)nake (i)n (t)he (m)iddle")
        print("---------------------------")
        print("usage: sitm [-h] [-l] INTERFACE TARGET_IP GATEWAY_IP [OPTIONS]")
        # TODO: "usage: sitm [-h] [-l] {probe|attack} INTERFACE [..] [OPTIONS]"
        # "sitm attack INTERFACE TARGET_IP [OPTIONS]"
        # **automatically determine gateway address
        print("--help: this message")
        print("--list: list available interfaces")
        # TODO: remove:
        print("--conf-test")
    elif sys.argv[1] in ["--list-interfaces", "-l"]:
        print_ifaces()
    else:
        try:
            iface_name = sys.argv[1]
            target_ip = sys.argv[2]
            gateway_ip = sys.argv[3]
            if argc > 4 and sys.argv[4] == "--conf-test":
                test_spoof_using_conf(iface_name, target_ip, gateway_ip)
            else:
                test_spoof(iface_name, target_ip, gateway_ip)
        except IndexError:
            print("missing arguments, expected three")
            sys.exit(1)


if __name__ == "__main__":
    main()
