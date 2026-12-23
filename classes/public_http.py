"""
Fetching URLs that come from feeds, directories and other third parties.

Such a URL is not trusted: it may point at the local network (or at a cloud
metadata service) or redirect there. These helpers only talk to public
addresses, follow redirects by hand so every hop is checked, and cap the size.
"""
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

from .utils import log

MAX_PUBLIC_REDIRECTS = 5


def new_public_session(user_agent=None):
    """
    A session for third-party URLs: no cookies of ours, and no proxy from the
    environment (a proxy would resolve the host name again, unchecked).
    """
    session = requests.Session()
    session.trust_env = False
    if user_agent:
        session.headers.update({"User-Agent": user_agent})
    return session


def _is_public_address(address):
    try:
        return ipaddress.ip_address(str(address).split("%")[0]).is_global
    except ValueError:
        return False


def is_public_http_url(url):
    """
    Whether a URL is plain http(s) and its host resolves only to public addresses.
    """
    parsed = urlparse(str(url))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        resolved = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError):
        return False
    addresses = {info[4][0] for info in resolved}
    return bool(addresses) and all(_is_public_address(address) for address in addresses)


def _connected_to_public_address(response):
    """
    Check the address the response actually came from. The name was checked
    before connecting, but a hostile DNS server can answer differently the
    second time; nothing from a non-public peer is read or returned.

    When the peer cannot be determined (the connection was already handed
    back), the earlier name check stands.
    """
    raw = getattr(response, "raw", None)
    connection = getattr(raw, "connection", None) or getattr(raw, "_connection", None)
    sock = getattr(connection, "sock", None)
    try:
        peer = sock.getpeername()[0] if sock is not None else None
    except (OSError, AttributeError, TypeError, IndexError):
        peer = None
    if not isinstance(peer, str):
        return True
    return _is_public_address(peer)


def fetch_public_url(session, url, max_bytes, timeout=30):
    """
    Fetch a third-party URL.

    :return: Tuple of (content bytes, Content-Type header, final URL), or None.
    """
    current_url = str(url)
    for _ in range(MAX_PUBLIC_REDIRECTS + 1):
        if not is_public_http_url(current_url):
            log(f"Not fetching {current_url}: not a public http(s) address", "warning")
            return None
        try:
            with session.get(current_url, timeout=timeout, allow_redirects=False, stream=True) as response:
                if not _connected_to_public_address(response):
                    log(f"Not fetching {current_url}: it connected to a non-public address", "warning")
                    return None
                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")
                    if not location:
                        return None
                    current_url = urljoin(current_url, location)
                    continue
                if not response.ok:
                    return None
                content = bytearray()
                for chunk in response.iter_content(chunk_size=65536):
                    content.extend(chunk)
                    if len(content) > max_bytes:
                        log(f"Skipping {current_url}: larger than {max_bytes} bytes", "warning")
                        return None
                return bytes(content), response.headers.get("Content-Type"), current_url
        except requests.RequestException:
            return None
    log(f"Not fetching {url}: too many redirects", "warning")
    return None
