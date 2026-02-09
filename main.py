"""Main entry point for manual testing."""

from __future__ import annotations

from port_scanner import get_open_ports

if __name__ == "__main__":
    target = input("Target (hostname or IP): ")
    start = int(input("Start port: "))
    end = int(input("End port: "))
    verbose_flag = input("Verbose output? [y/N]: ").strip().lower().startswith("y")

    result = get_open_ports(target, [start, end], verbose_flag)
    print(result)
