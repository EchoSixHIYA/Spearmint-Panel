"""Service startup policy for the current host boot."""
from pathlib import Path
import sys

from .platforms import boot_id


BOOT_ACTOR = 'spearmint:boot'
BOOT_SETTINGS = ('autostart', 'autostart_set_boot')


def generation() -> str:
    if sys.platform == 'linux':
        try:
            return Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip()
        except OSError:
            pass
    return boot_id()


def requested(service, boot: str) -> bool:
    return (service.managed and service.spec.get('autostart') is True
            and service.spec.get('autostart_set_boot') != boot)


def key(service_id: str, boot: str) -> str:
    return f'boot:{boot}:{service_id}'
