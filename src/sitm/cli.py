"""Main entrypoint for sitm CLI. Handles arguemnt parsing and initializing the utility"""

import logging
import sys

from scapy.config import conf
from scapy.interfaces import IFACES, NetworkInterface
from scapy.interfaces import resolve_iface

from .mitm import MITM


def print_ifaces() -> None:
    print(IFACES)


def test_mitm(target: str):
    attack_session = MITM(target)
    attack_session.attack()


def print_temp_help() -> None:
    print("(s)nake (i)n (t)he (m)iddle")
    print("---------------------------")
    print("usage: sitm [-h] [-l] {probe|attack} [..] [OPTIONS]")
    print("sitm probe INTERFACE: lists hosts on network")
    print(
        "sitm attack INTERFACE TARGET_IP: start MITM attack and print live packet capture until interrupted"
    )
    print()
    print("optionals:")
    print("\t--help, -h: this message")
    print("\t--list, -l: list available interfaces")


def main() -> None:
    # **automatically determine gateway address ?
    # NOTE: the above now occurs within MITM

    # Silence scapy's progress output and non-error log messages
    conf.verb = 0
    logging.getLogger("scapy").setLevel(logging.ERROR)

    # TODO: use argparse or click to properly handle cmdline args
    # temporary solution to argument parsing
    argc = len(sys.argv)
    if argc == 1 or sys.argv[1] in ["--help", "-h"]:
        print_temp_help()
    elif sys.argv[1] in ["--list-interfaces", "-l"]:
        print_ifaces()
    elif sys.argv[1] == "probe":
        # TODO: list hosts
        print("todo: probe function")
        sys.exit(0)
    elif sys.argv[1] == "attack":
        try:
            iface_name = sys.argv[2]
            iface: NetworkInterface
            iface = resolve_iface(iface_name)
            conf.iface = iface  # sets globally
            target_ip = sys.argv[3]
            test_mitm(target_ip)
        except ValueError as e:
            # cannot resolve iface
            print(e)
            sys.exit(1)
        except IndexError:
            print("missing arguments, expected three")
            sys.exit(1)
    else:
        print_temp_help()


if __name__ == "__main__":
    main()
