"""Command-line entry point for Snake in the Middle (SITM)."""

import argparse
import logging
import sys
from ipaddress import IPv4Address


def parse_ipv4(value: str) -> str:
    """Validate an IPv4 address supplied on the command line.

    Args:
        value: Address supplied by the user.

    Returns:
        The validated IPv4 address as a string.

    Raises:
        argparse.ArgumentTypeError: If the address is not valid IPv4.
    """
    try:
        return str(IPv4Address(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid IPv4 address: {value}") from exc


def build_parser() -> argparse.ArgumentParser:
    """Define the supported command-line options and subcommands.

    Returns:
        The configured argument parser.
    """
    parser = argparse.ArgumentParser(
        prog="sitm",
        description="Snake in the Middle (SITM): basic python MITM utility.",
    )
    parser.add_argument(
        "-l",
        "--list-interfaces",
        "--list",
        action="store_true",
        dest="list_interfaces",
        help="list available network interfaces",
    )

    commands = parser.add_subparsers(dest="command", title="commands")
    probe = commands.add_parser("probe", help="discover network hosts")
    probe.add_argument("interface", metavar="INTERFACE", help="network interface")
    attack = commands.add_parser(
        "attack", help="start a MITM attack against the given target"
    )
    attack.add_argument("interface", metavar="INTERFACE", help="network interface")
    attack.add_argument(
        "target_ip", metavar="TARGET_IP", type=parse_ipv4, help="target IPv4 address"
    )
    return parser


def print_ifaces() -> None:
    """Display the network interfaces recognized by Scapy."""
    from scapy.interfaces import IFACES

    print(IFACES)


def run_attack(interface: str, target_ip: str) -> None:
    """Pass the requested lab session to the existing MITM backend.

    Args:
        interface: Name of the network interface.
        target_ip: Validated target IPv4 address.

    Raises:
        ValueError: If the interface cannot be resolved.
    """
    from scapy.config import conf
    from scapy.interfaces import resolve_iface

    from .mitm import MITM

    conf.verb = 0
    logging.getLogger("scapy").setLevel(logging.ERROR)
    iface = resolve_iface(interface)
    session = MITM(target_ip, iface=iface)
    session.attack()


def run_probe(interface: str) -> None:
    """Run a single, non-continuous netowrk probe (look for hosts) with the provided interface.

    Args:
        interface: Name of the network interface
    """
    from scapy.config import conf
    from scapy.interfaces import resolve_iface

    from .probe import Prober

    # code reuse...
    conf.verb = 0
    logging.getLogger("scapy").setLevel(logging.ERROR)
    iface = resolve_iface(interface)
    p = Prober(iface)
    p.show()


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and dispatch the selected command.

    Args:
        argv: Arguments to parse; defaults to the command line.

    Returns:
        Zero for success, or a nonzero status for an unsuccessful operation.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces and args.command is not None:
        parser.error("--list-interfaces cannot be combined with a subcommand")

    try:
        if args.list_interfaces:
            print_ifaces()
        elif args.command == "probe":
            run_probe(args.interface)
        elif args.command == "attack":
            run_attack(args.interface, args.target_ip)
        else:
            parser.print_help()
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"sitm: error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
