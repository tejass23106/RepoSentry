"""SEC-02: refuse loopback/private/link-local/metadata destinations before any outbound request."""
import ipaddress
import socket

from app.core.errors import AppError


def assert_public_host(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise AppError("HOST_UNRESOLVABLE", "The host could not be resolved.", 502)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            raise AppError("HOST_BLOCKED", "The host resolves to a blocked address.", 400)
