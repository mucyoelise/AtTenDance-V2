"""IANA time zone names: validation and the server's default zone."""
import os
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

def valid_timezone(name):
    """True if name is an IANA time zone such as "Africa/Kigali"."""
    if not name or not isinstance(name, str):
        return False
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return False
    return True


def _system_timezone():
    """The server's IANA zone (from TZ or /etc/localtime), or None if unknown."""
    candidates = [os.environ.get("TZ", "").lstrip(":")]
    try:
        target = os.path.realpath("/etc/localtime")
        if "zoneinfo/" in target:
            candidates.append(target.split("zoneinfo/", 1)[1])
    except OSError:
        pass
    return next((name for name in candidates if valid_timezone(name)), None)


def default_timezone():
    """The time zone for the Default organization: DEFAULT_TIMEZONE, else the server's, else UTC."""
    configured = os.environ.get("DEFAULT_TIMEZONE", "").strip()
    if configured:
        if not valid_timezone(configured):
            raise RuntimeError(f"DEFAULT_TIMEZONE={configured!r} is not a known time zone, e.g. Africa/Kigali")
        return configured
    return _system_timezone() or "UTC"


def choices():
    """Every IANA zone name, sorted, for a time zone picker."""
    from zoneinfo import available_timezones

    return sorted(zone for zone in available_timezones() if "/" in zone and not zone.startswith(("Etc/", "SystemV/")))
