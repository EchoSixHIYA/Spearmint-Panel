"""Select a local listener for a Grove member independently of its identity."""
from ipaddress import ip_address, ip_network
import socket

import psutil

from .peer.pairing import fixed_mesh_ip


def active_addresses():
    addresses = {}
    stats = psutil.net_if_stats()
    for name, entries in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        for entry in entries:
            if entry.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            try:
                address = fixed_mesh_ip(entry.address)
                mask = ip_address(entry.netmask) if entry.netmask else None
                network = ip_network((address, int(mask).bit_count()), strict=False) if mask else None
            except ValueError:
                continue
            addresses[address] = network
    return addresses


def route_addresses(voters):
    for voter in voters:
        family = socket.AF_INET6 if ':' in voter.address else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as route:
                route.connect((voter.address, voter.port))
                yield route.getsockname()[0]
        except OSError:
            continue


def listener_address(voters, previous=None, *, unavailable=None):
    addresses = active_addresses()
    # Windows may still report a DHCP address after bind() has rejected it.
    if unavailable is not None and previous == unavailable:
        addresses = {ip: network for ip, network in addresses.items() if ip != unavailable}
    if previous in addresses:
        return previous
    if not addresses:
        return None

    if previous:
        old = ip_address(previous)
        same_subnet = [(network.prefixlen, address) for address, network in addresses.items()
                       if network is not None and old in network]
        if same_subnet:
            if len(same_subnet) > 1:
                candidates = {address for _, address in same_subnet}
                for address in route_addresses(voters):
                    if address in candidates:
                        return address
            return max(same_subnet)[1]

    for address in route_addresses(voters):
        if address in addresses:
            return address

    # An offline node can still serve its LAN if there is only one suitable address.
    if len(addresses) == 1:
        return next(iter(addresses))
    if previous is None:
        # Retain the initial setup fallback when the host has no route to a voter yet.
        try:
            return next((entry[4][0] for entry in socket.getaddrinfo(socket.gethostname(), None)
                         if entry[4][0] in addresses), None)
        except OSError:
            pass
    return None
