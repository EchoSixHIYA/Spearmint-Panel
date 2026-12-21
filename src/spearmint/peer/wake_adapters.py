"""Local wake hints. Never change power policy or use MACs as node identity."""
from functools import lru_cache
from pathlib import Path
import os
import re
import subprocess
import sys
import time


def _windows():
    """Match powercfg's device descriptions to adapter aliases, including renamed NICs."""
    import ctypes as ct

    class Adapter(ct.Structure):
        pass

    # IP_ADAPTER_ADDRESSES through IfType. The linked list is owned by buf.
    Adapter._fields_ = [
        ('header', ct.c_uint64), ('next', ct.POINTER(Adapter)),
        ('addresses', ct.c_void_p * 6), ('description', ct.c_wchar_p),
        ('alias', ct.c_wchar_p), ('physical', ct.c_ubyte * 8),
        ('length', ct.c_uint32), ('flags', ct.c_uint32),
        ('mtu', ct.c_uint32), ('kind', ct.c_uint32),
    ]
    size = ct.c_uint32(16384)
    for _ in range(3):
        buf = ct.create_string_buffer(size.value)
        result = ct.windll.iphlpapi.GetAdaptersAddresses(0, 0, None, buf, ct.byref(size))
        if result != 111:  # ERROR_BUFFER_OVERFLOW
            break
    if result:
        return {}
    armed = set()
    try:
        tool = Path(os.environ['SystemRoot']) / 'System32' / 'powercfg.exe'
        query = subprocess.run([str(tool), '/devicequery', 'wake_armed'], capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW, timeout=2, check=True)
        armed = set(query.stdout.decode('oem', errors='replace').splitlines())
    except (KeyError, OSError, subprocess.SubprocessError):
        pass
    result = {}
    ptr = ct.cast(buf, ct.POINTER(Adapter))
    while ptr:
        row = ptr.contents
        if row.kind in (6, 71):  # IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211
            result[row.alias] = (row.description in armed, row.kind == 6)
        ptr = row.next
    return result


def _linux(name):
    device = Path('/sys/class/net') / name
    wired = not ((device / 'wireless').exists() or (device / 'phy80211').exists()
                 or name.startswith('wl'))
    for tool in ('/usr/sbin/ethtool', '/sbin/ethtool'):
        if not Path(tool).is_file():
            continue
        try:
            query = subprocess.run([tool, name], capture_output=True, timeout=1, check=True)
            return bool(re.search(rb'^\s*Wake-on:\s*\w*g', query.stdout, re.M)), wired
        except (OSError, subprocess.SubprocessError):
            break
    return False, wired


@lru_cache(maxsize=2)
def _windows_snapshot(period):
    return _windows()


@lru_cache(maxsize=32)
def _linux_snapshot(name, period):
    return _linux(name)


def priority(name):
    # A missing hint (no driver query permission, or no tool installed) must
    # not discard a usable address. The receiver can try alternate NICs.
    period = int(time.monotonic() // 60)
    fallback = (False, not re.match(r'wl|wi-?fi|wireless|无线', name, re.I))
    if sys.platform == 'win32':
        return _windows_snapshot(period).get(name, fallback)
    if sys.platform == 'linux' and name and not name.startswith('-') and '/' not in name:
        return _linux_snapshot(name, period)
    return fallback
