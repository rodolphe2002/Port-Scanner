"""Port scanner implementation for FreeCodeCamp Information Security project."""

from __future__ import annotations

import ipaddress
import socket
from typing import Iterable, List, Sequence, Tuple, Union

from common_ports import common_ports

PortRange = Sequence[int]


class PortScannerError(Exception):
    """Base exception for port scanner errors."""


def _normalize_port_range(port_range: PortRange) -> Tuple[int, int]:
    if len(port_range) != 2:
        raise PortScannerError("Port range must contain exactly two elements.")
    start, end = int(port_range[0]), int(port_range[1])
    if start > end:
        start, end = end, start
    if start < 0 or end > 65535:
        raise PortScannerError("Port numbers must be in range 0-65535.")
    return start, end


def _is_ipv4_literal(target: str) -> bool:
    return all(ch.isdigit() or ch == "." for ch in target)


def _resolve_target(target: str) -> Tuple[str, str, bool]:
    """Return tuple(display_target, ip_address, is_ip_literal)."""
    if _is_ipv4_literal(target):
        try:
            ip_obj = ipaddress.ip_address(target)
        except ValueError as exc:  # invalid IP literal
            raise PortScannerError("Error: Invalid IP address") from exc
        ip_str = str(ip_obj)
        display_target = target
        # Attempt reverse DNS lookup for nicer verbose output
        try:
            display_target = socket.gethostbyaddr(ip_str)[0]
        except (socket.herror, socket.gaierror):
            display_target = target
        return display_target, ip_str, True

    try:
        ip_str = socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise PortScannerError("Error: Invalid hostname") from exc
    display_target = target
    return display_target, ip_str, False


def _scan_ports(ip_address: str, ports: Iterable[int]) -> List[int]:
    open_ports: List[int] = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            result = sock.connect_ex((ip_address, port))
            if result == 0:
                open_ports.append(port)
    return open_ports


def _format_verbose(display_target: str, ip_address: str, ports: Iterable[int]) -> str:
    lines = [
        f"Open ports for {display_target} ({ip_address})",
        "PORT     SERVICE",
    ]
    for port in ports:
        service = common_ports.get(port, "unknown")
        lines.append(f"{port:<9}{service}")
    return "\n".join(lines)


def get_open_ports(
    target: str,
    port_range: PortRange,
    verbose: bool | None = False,
) -> Union[List[int], str]:
    """Scan a target for open ports within the supplied range.

    Args:
        target: Target hostname or IPv4 address.
        port_range: Sequence with two integers, start and end port inclusive.
        verbose: When True, return formatted string instead of list.
    """

    try:
        start_port, end_port = _normalize_port_range(port_range)
        display_target, ip_address, _ = _resolve_target(target)
        ports_to_check = range(start_port, end_port + 1)
        open_ports = _scan_ports(ip_address, ports_to_check)
    except PortScannerError as err:
        message = str(err)
        if not message.startswith("Error:"):
            message = f"Error: {message}"
        return message

    if verbose:
        return _format_verbose(display_target, ip_address, open_ports)
    return open_ports


__all__ = ["get_open_ports"]
