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
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError

from .utils import log

MAX_PUBLIC_REDIRECTS = 5


def _is_public_address(address):
    try:
        return ipaddress.ip_address(str(address).split("%")[0]).is_global
    except ValueError:
        return False


class _PublicOnlyMixin:
    """
    Refuses the connection unless the socket really reached a public address.

    The host name is checked before a request is made, but a hostile DNS server
    can answer differently when the connection is opened. Checking the connected
    socket, before any request bytes are sent, closes that gap.
    """

    def _new_conn(self):
        sock = super()._new_conn()
        try:
            public = _is_public_address(sock.getpeername()[0])
        except (OSError, IndexError, TypeError):
            public = False
        if not public:
            sock.close()
            raise NewConnectionError(self, "refusing to connect to a non-public address")
        return sock


class _PublicHTTPConnection(_PublicOnlyMixin, HTTPConnection):
    pass


class _PublicHTTPSConnection(_PublicOnlyMixin, HTTPSConnection):
    pass


class _PublicHTTPPool(HTTPConnectionPool):
    ConnectionCls = _PublicHTTPConnection


class _PublicHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _PublicHTTPSConnection


class _PublicOnlyAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _PublicHTTPPool, "https": _PublicHTTPSPool}


def new_public_session(user_agent=None):
    """
    A session for third-party URLs: no cookies of ours, no proxy from the
    environment (a proxy would resolve the host name again, unchecked), and
    connections to public addresses only.
    """
    session = requests.Session()
    session.trust_env = False
    session.mount("http://", _PublicOnlyAdapter())
    session.mount("https://", _PublicOnlyAdapter())
    if user_agent:
        session.headers.update({"User-Agent": user_agent})
    return session


def is_public_http_url(url):
    """
    Whether a URL is plain http(s) and its host resolves only to public addresses.
    """
    url = str(url)
    # Characters that URL parsers disagree about: what is checked here must be
    # the host the HTTP client will connect to.
    if "\\" in url or any(character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F for character in url):
        return False
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        resolved = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError):
        return False
    addresses = {info[4][0] for info in resolved}
    return bool(addresses) and all(_is_public_address(address) for address in addresses)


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
