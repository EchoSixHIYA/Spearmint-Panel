"""Select a local listener for a Grove member independently of its identity."""
from ipaddress import ip_address, ip_network
import socket
import re

import psutil

from .peer.pairing import fixed_mesh_ip, mesh_ip


# Prefer normal interfaces. Keep virtual-only hosts (VMs, containers) usable.
_VIRTUAL = re.compile(r'^(?:vethernet|vmware|virtualbox|docker|br-|veth|virbr|vmnet|'
                      r'tun\d|tap\d|utun|tailscale|zerotier|wg\d|meta$|本地连接\*)', re.I)


def manual_listener(db, address):
    # A later port-only edit must not erase a manual interface choice.
    for event, reason in db.execute("""SELECT event,reason FROM audit WHERE event IN
                         ('mesh.listener_port_changed','mesh.listener_rebound') ORDER BY id DESC"""):
        if event == 'mesh.listener_rebound':
            return False
        before, _, after = (reason or '').partition(' -> ')
        if before.rpartition(':')[0] != after.rpartition(':')[0]:
            return after.rpartition(':')[0] == address
    return False


def on_link(address, interfaces, local=None):
    """Only unicast private destinations on a live local subnet qualify."""
    try:
        remote = ip_address(mesh_ip(address))
    except ValueError:
        return False
    if address in interfaces:
        return False
    for ip, network in interfaces.items():
        if (local is not None and local != ip) or not network or remote not in network:
            continue
        if network.num_addresses <= 2 or (remote != network.network_address and
                                          (remote.version == 6 or remote != network.broadcast_address)):
            return True
    return False


def active_addresses(*, include_virtual=False):
    addresses = {}
    virtual = {}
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
            if mask and (mask.version != ip_address(address).version or
                         int(network.netmask) != int(mask) or network.prefixlen == 0):
                continue
            target = virtual if _VIRTUAL.match(name) else addresses
            target[address] = network
    return virtual | addresses if include_virtual else addresses or virtual


def route_addresses(voters):
    for voter in voters:
        family = socket.AF_INET6 if ':' in voter.address else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as route:
                route.connect((voter.address, voter.port))
                yield route.getsockname()[0]
        except OSError:
            continue


def listener_address(voters, previous=None, *, unavailable=None, pinned=False):
    addresses = active_addresses(include_virtual=True) if pinned else active_addresses()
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
