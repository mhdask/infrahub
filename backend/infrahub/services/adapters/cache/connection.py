from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

from infrahub.exceptions import RedisUrlError

if TYPE_CHECKING:
    import redis.asyncio as redis

    from infrahub.config import CacheSettings

# Connection URL schemes. A `+sentinel` suffix selects Sentinel discovery; a `rediss`
# prefix turns on TLS for the data nodes. The grammar follows the `redis-sentinel-url`
# convention: redis+sentinel://[user:pass@]host:port[,host2:port2,...]/service_name[/db][?params]
SCHEME_SENTINEL = frozenset({"redis+sentinel", "rediss+sentinel"})
SCHEME_TLS = frozenset({"rediss", "rediss+sentinel"})
SCHEME_ALL = frozenset({"redis", "rediss"}) | SCHEME_SENTINEL

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
_SECRET_QUERY_KEYS = frozenset({"password", "sentinel_password"})
_REDACTED = "***"
_DEFAULT_PORT = 6379


@dataclass(frozen=True)
class RedisConnectionConfig:
    """Validated description of a Redis connection parsed from a URL.

    ``connection_kwargs`` and ``sentinel_kwargs`` hold redis-py-native keys (``username``,
    ``password``, ``ssl``, ``ssl_cert_reqs``, ``ssl_check_hostname``, ``ssl_ca_certs``) so a
    caller can splat them directly. In Sentinel mode ``connection_kwargs`` applies to the
    data-node (master) connections and ``sentinel_kwargs`` to the Sentinel daemons.
    """

    db: int
    is_sentinel: bool
    host: str | None = None
    port: int | None = None
    service_name: str | None = None
    sentinels: tuple[tuple[str, int], ...] = ()
    connection_kwargs: dict[str, object] = field(default_factory=dict)
    sentinel_kwargs: dict[str, object] = field(default_factory=dict)


def redact_redis_url(url: str) -> str:
    """Return ``url`` with the userinfo password and sensitive query values masked."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return _REDACTED

    netloc = parts.netloc
    if "@" in netloc:
        userinfo, hostpart = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, _ = userinfo.split(":", 1)
            userinfo = f"{user}:{_REDACTED}"
        netloc = f"{userinfo}@{hostpart}"

    query = ""
    if parts.query:
        pairs = []
        for key, values in parse_qs(parts.query, keep_blank_values=True).items():
            value = _REDACTED if key in _SECRET_QUERY_KEYS else (values[0] if values else "")
            pairs.append(f"{key}={value}")
        query = "&".join(pairs)

    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def _to_bool(value: str, *, url: str) -> bool:
    normalized = value.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise RedisUrlError(f"Invalid boolean value {value!r} in cache URL: {redact_redis_url(url)}")


def _parse_db(segment: str, *, url: str) -> int:
    try:
        db = int(segment)
    except ValueError as exc:
        raise RedisUrlError(f"Invalid database index {segment!r} in cache URL: {redact_redis_url(url)}") from exc
    if not 0 <= db <= 15:
        raise RedisUrlError(f"Database index {db} out of range (0-15) in cache URL: {redact_redis_url(url)}")
    return db


def _split_members(hostpart: str, *, url: str) -> list[tuple[str, int]]:
    """Split a comma-separated ``host:port,host2:port2`` netloc into members.

    ``urlsplit`` only exposes the segment before the first comma through ``.hostname``/``.port``,
    so the multi-host netloc is split by hand.

    Raises:
        RedisUrlError: When a member is missing a host or has a non-numeric port, or no member is found.

    """
    members: list[tuple[str, int]] = []
    for raw_entry in hostpart.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        host, separator, port_str = entry.rpartition(":")
        if not separator:
            host, port_str = entry, str(_DEFAULT_PORT)
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if not host:
            raise RedisUrlError(f"Missing host in cache URL: {redact_redis_url(url)}")
        try:
            port = int(port_str)
        except ValueError as exc:
            raise RedisUrlError(f"Invalid port {port_str!r} in cache URL: {redact_redis_url(url)}") from exc
        members.append((host, port))
    if not members:
        raise RedisUrlError(f"No host found in cache URL: {redact_redis_url(url)}")
    return members


def _build_ssl_kwargs(*, enabled: bool, query: dict[str, list[str]], url: str, prefix: str = "") -> dict[str, object]:
    if not enabled:
        return {"ssl": False}
    insecure = _to_bool(query.get(f"{prefix}tls_insecure", ["false"])[0], url=url)
    return {
        "ssl": True,
        "ssl_cert_reqs": "none" if insecure else "optional",
        "ssl_check_hostname": not insecure,
        "ssl_ca_certs": query.get(f"{prefix}tls_ca_file", [None])[0],
    }


def parse_redis_url(url: str) -> RedisConnectionConfig:
    """Parse a Redis connection URL into a validated ``RedisConnectionConfig``.

    Raises:
        RedisUrlError: With secrets redacted, for any unsupported scheme, malformed member list,
            missing Sentinel service name, or out-of-range database index.

    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in SCHEME_ALL:
        raise RedisUrlError(f"Unsupported scheme {parts.scheme!r} in cache URL: {redact_redis_url(url)}")

    is_sentinel = scheme in SCHEME_SENTINEL
    tls_default = scheme in SCHEME_TLS

    netloc = parts.netloc
    userinfo = ""
    hostpart = netloc
    if "@" in netloc:
        userinfo, hostpart = netloc.rsplit("@", 1)

    username: str | None = None
    password: str | None = None
    if userinfo:
        if ":" in userinfo:
            raw_user, raw_password = userinfo.split(":", 1)
            username = unquote(raw_user) or None
            password = unquote(raw_password)
        else:
            username = unquote(userinfo) or None

    members = _split_members(hostpart, url=url)
    path_segments = [segment for segment in parts.path.split("/") if segment]
    query = parse_qs(parts.query, keep_blank_values=True)

    connection_kwargs: dict[str, object] = {}
    if username is not None:
        connection_kwargs["username"] = username
    if password is not None:
        connection_kwargs["password"] = password
    connection_kwargs.update(_build_ssl_kwargs(enabled=tls_default, query=query, url=url))

    if not is_sentinel:
        if len(members) > 1:
            raise RedisUrlError(f"Multiple hosts require a +sentinel scheme: {redact_redis_url(url)}")
        db = _parse_db(path_segments[0], url=url) if path_segments else 0
        host, port = members[0]
        return RedisConnectionConfig(
            db=db, is_sentinel=False, host=host, port=port, connection_kwargs=connection_kwargs
        )

    if not path_segments:
        raise RedisUrlError(f"A Sentinel cache URL requires a service name: {redact_redis_url(url)}")
    service_name = path_segments[0]
    db = _parse_db(path_segments[1], url=url) if len(path_segments) > 1 else 0

    sentinel_kwargs: dict[str, object] = {}
    sentinel_username = query.get("sentinel_username", [None])[0]
    sentinel_password = query.get("sentinel_password", [None])[0]
    if sentinel_username:
        sentinel_kwargs["username"] = sentinel_username
    if sentinel_password:
        sentinel_kwargs["password"] = sentinel_password
    sentinel_ssl_raw = query.get("sentinel_ssl", [None])[0]
    sentinel_tls = tls_default if sentinel_ssl_raw is None else _to_bool(sentinel_ssl_raw, url=url)
    sentinel_kwargs.update(_build_ssl_kwargs(enabled=sentinel_tls, query=query, url=url, prefix="sentinel_"))

    return RedisConnectionConfig(
        db=db,
        is_sentinel=True,
        service_name=service_name,
        sentinels=tuple(members),
        connection_kwargs=connection_kwargs,
        sentinel_kwargs=sentinel_kwargs,
    )


def build_redis_connection(settings: CacheSettings) -> redis.Redis:
    """Build the Redis connection shared by the cache adapter and the lock registry.

    When ``settings.url`` is set it is authoritative and selects single-node or Sentinel mode
    from its scheme. Otherwise the scalar connection settings are used (single-node).
    """
    import redis.asyncio as redis
    from redis import UsernamePasswordCredentialProvider

    if settings.url is None:
        credential_provider: UsernamePasswordCredentialProvider | None = None
        if settings.username and settings.password:
            credential_provider = UsernamePasswordCredentialProvider(
                username=settings.username, password=settings.password
            )
        return redis.Redis(
            host=settings.address,
            port=settings.service_port,
            db=settings.database,
            credential_provider=credential_provider,
            ssl=settings.tls_enabled,
            ssl_cert_reqs="optional" if not settings.tls_insecure else "none",
            ssl_check_hostname=not settings.tls_insecure,
            ssl_ca_certs=settings.tls_ca_file,
        )

    parsed = parse_redis_url(settings.url.get_secret_value())
    if parsed.is_sentinel:
        sentinel = redis.Sentinel(
            list(parsed.sentinels),
            sentinel_kwargs=parsed.sentinel_kwargs,
            **parsed.connection_kwargs,
        )
        # parse_redis_url guarantees a service name in Sentinel mode.
        assert parsed.service_name is not None
        return sentinel.master_for(parsed.service_name, db=parsed.db)
    return redis.Redis(host=parsed.host, port=parsed.port, db=parsed.db, **parsed.connection_kwargs)
