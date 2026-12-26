import json
import os
import re
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from datetime import datetime
from typing import Optional

from awid.db_config import pool_sizes_from_env
from awid.did import did_from_public_key, public_key_from_did
from awid.dns_verify import DEFAULT_AWID_REGISTRY_URL
from awid.log import canonical_server_origin
from awid.ratelimit import normalize_service_token
from awid.registry import RegistryDiscovery
from awid.utc_timestamps import parse_utc_seconds
from awid.team_ids import build_team_id, parse_team_id
from awid.signing import load_signing_key_pem
from aweb_naapp.hooks.strictjson import parse_strict
from aweb_naapp.key_file import read_key_file
from aweb_naapp.egress import EgressRefused, InternalDestinations
from aweb_naapp.egress.addresses import check_internal_cidr

from aweb.app_registry import canonical_app_origin
from aweb.service_errors import ServiceError


def _env_bool(*names: str, default: bool = False) -> bool:
    for name in names:
        value = os.getenv(name)
        if value is None:
            continue
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return default


def _env_optional_int(*names: str) -> Optional[int]:
    for name in names:
        value = os.getenv(name)
        if value is None or not value.strip():
            continue
        return int(value)
    return None


@dataclass(frozen=True)
class AppInternalOrigins:
    """The exact app origins the operator lets this server fetch manifests from
    on internal addresses, and the one network those addresses must lie in."""

    origins: frozenset[str] = frozenset()
    cidr: IPv4Network | IPv6Network | None = None

    @property
    def destinations(self) -> InternalDestinations:
        return (
            InternalDestinations.ALLOWED
            if self.origins
            else InternalDestinations.DISABLED
        )


def get_app_internal_origins() -> AppInternalOrigins:
    """Read AWEB_APP_INTERNAL_ORIGINS (a JSON list of exact HTTPS origins) and
    AWEB_APP_INTERNAL_CIDR (their network), supplied together or not at all.

    Unset, every app origin is public: a manifest on a private address is
    refused. These are operator startup settings; no install request names them.
    """
    raw_origins = (os.getenv("AWEB_APP_INTERNAL_ORIGINS") or "").strip()
    raw_cidr = (os.getenv("AWEB_APP_INTERNAL_CIDR") or "").strip()
    if not raw_origins and not raw_cidr:
        return AppInternalOrigins()
    if not raw_origins or not raw_cidr:
        raise ValueError(
            "AWEB_APP_INTERNAL_ORIGINS and AWEB_APP_INTERNAL_CIDR must be supplied together"
        )
    try:
        listed = json.loads(raw_origins)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "AWEB_APP_INTERNAL_ORIGINS must be a JSON list of exact HTTPS origins"
        ) from exc
    if (
        not isinstance(listed, list)
        or not listed
        or not all(isinstance(entry, str) for entry in listed)
    ):
        raise ValueError(
            "AWEB_APP_INTERNAL_ORIGINS must be a JSON list of exact HTTPS origins"
        )
    origins = set()
    for entry in listed:
        try:
            origins.add(canonical_app_origin(entry))
        except (ServiceError, EgressRefused, ValueError) as exc:
            raise ValueError(
                f"AWEB_APP_INTERNAL_ORIGINS: {entry!r} is not an exact HTTPS origin"
            ) from exc
    try:
        cidr = check_internal_cidr(ip_network(raw_cidr, strict=True))
    except (ValueError, EgressRefused) as exc:
        raise ValueError(
            "AWEB_APP_INTERNAL_CIDR must be an exact, permitted internal network"
        ) from exc
    return AppInternalOrigins(frozenset(origins), cidr)


FEDERATION_OUTBOUND_SETTING = "AWEB_FEDERATION_OUTBOUND"


@dataclass(frozen=True)
class FederationOutbound:
    """Where this server may deliver federated mail and chat.

    ``origins`` is None when the operator set nothing, and delivery goes to any
    origin the delivery transport admits; empty when it is ``off``; otherwise
    the canonical origins it may deliver to and no others. ``refusal`` names
    why a setting that cannot be read refuses every delivery.
    """

    origins: frozenset[str] | None = None
    refusal: str = ""

    def refuses(self, origin: str) -> str:
        """Why a delivery to the canonical ``origin`` is refused, or "" when it may go."""
        if self.refusal:
            return self.refusal
        if self.origins is None:
            return ""
        if not self.origins:
            return f"{FEDERATION_OUTBOUND_SETTING} is off"
        if origin not in self.origins:
            return f"{FEDERATION_OUTBOUND_SETTING} does not list this origin"
        return ""


def parse_federation_outbound(raw: str | None) -> FederationOutbound:
    """Read ``AWEB_FEDERATION_OUTBOUND``: unset or blank, ``off``, or a
    comma-separated list of origins (``scheme://host[:port]``). Raises
    ``ValueError`` naming the setting and the entry it cannot read."""
    raw = (raw or "").strip()
    if not raw:
        return FederationOutbound()
    if raw.lower() == "off":
        return FederationOutbound(origins=frozenset())
    origins = set()
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            origins.add(canonical_server_origin(entry))
        except ValueError as exc:
            raise ValueError(
                f"{FEDERATION_OUTBOUND_SETTING} entry {entry!r} is not a server origin ({exc}): "
                "set it to off, or to a comma-separated list of origins such as https://aweb.example.com"
            ) from None
    if not origins:
        raise ValueError(
            f"{FEDERATION_OUTBOUND_SETTING} lists no origin: leave it unset, set it to off, or list origins"
        )
    return FederationOutbound(origins=frozenset(origins))


def get_federation_outbound() -> FederationOutbound:
    """The operator's switch for federated delivery, read at call time.

    A value that cannot be read refuses every delivery: this is a data
    boundary, so it fails closed. Start-up refuses the same value, through
    get_settings, before any send."""
    try:
        return parse_federation_outbound(os.getenv(FEDERATION_OUTBOUND_SETTING))
    except ValueError:
        return FederationOutbound(
            origins=frozenset(),
            refusal=f"{FEDERATION_OUTBOUND_SETTING} is not a valid setting",
        )


@dataclass
class Settings:
    host: str
    port: int
    log_level: str
    reload: bool
    redis_url: str
    database_url: str
    database_uses_transaction_pooler: bool
    database_statement_cache_size: Optional[int]
    presence_ttl_seconds: int
    awid_registry_url: str
    registry_discovery: RegistryDiscovery
    awid_service_token: str | None
    public_origin: str
    dashboard_jwt_secret: str
    require_registered_certificates: bool
    app_grant_max_age_seconds: int
    hook_producer_keys: tuple["HookProducerKey", ...]
    federation_outbound: FederationOutbound = field(default_factory=FederationOutbound)
    awid_member_signing_keys: dict[str, bytes] = field(default_factory=dict, repr=False)
    app_internal_origins: AppInternalOrigins = field(default_factory=AppInternalOrigins)


def get_awid_registry_url() -> str:
    value = (os.getenv("AWID_REGISTRY_URL") or "").strip()
    if not value:
        return DEFAULT_AWID_REGISTRY_URL
    if value.lower() == "local":
        raise ValueError(
            "AWID_REGISTRY_URL=local is no longer supported. Run the awid service separately and point AWEB at its HTTP origin."
        )
    return value


def get_registry_discovery() -> RegistryDiscovery:
    """Whether a domain's record names its registry, or this server's answers for all."""
    value = os.getenv("AWEB_REGISTRY_DISCOVERY")
    if value is None:
        return RegistryDiscovery.DNS
    try:
        return RegistryDiscovery(value)
    except ValueError:
        raise ValueError(
            f"AWEB_REGISTRY_DISCOVERY is {value!r}; it is dns (the registry that a "
            "domain's _awid record names, else AWID_REGISTRY_URL) or own "
            "(AWID_REGISTRY_URL for every domain, with no look-up)"
        ) from None


def get_awid_service_token() -> str | None:
    return normalize_service_token(os.getenv("AWID_SERVICE_TOKEN"))


def load_member_signing_keys(
    manifest: Path, *, allow_empty: bool = False
) -> dict[str, bytes]:
    """The member keys a team-to-key-file manifest names, by canonical team ID.

    The manifest is strict JSON and holds paths, never key material; a
    relative path is relative to the manifest. Each key file passes the
    shared key-file checks. Raises OSError, ValueError or TypeError, whose
    messages the callers replace with their own: none repeats a file's
    content.
    """
    manifest = manifest.expanduser()
    entries = parse_strict(manifest.read_bytes())
    if not isinstance(entries, dict) or (not entries and not allow_empty):
        raise ValueError("expected a nonempty team-to-key-file object")
    keys = {}
    for team_id, filename in entries.items():
        if build_team_id(*parse_team_id(team_id)) != team_id:
            raise ValueError("team IDs must be canonical name:domain values")
        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("each team must name a PEM key file")
        path = Path(filename).expanduser()
        if not path.is_absolute():
            path = manifest.parent / path
        keys[team_id] = load_signing_key_pem(read_key_file(path))
    return keys


def get_awid_member_signing_keys() -> dict[str, bytes]:
    """Load existing aw Ed25519 seed PEM keys, indexed by canonical team ID.

    The JSON manifest contains paths, never key material. Relative paths are
    relative to that manifest. Each key file is read with
    :func:`aweb_naapp.key_file.read_key_file`, so it passes the same file checks
    as every other mounted key. Only ordinary member keys belong here, not the
    customer's team controller key. Certificates are registered at AWID.
    """
    filename = os.getenv("AWID_MEMBER_KEYS_FILE", "").strip()
    if not filename:
        return {}
    try:
        return load_member_signing_keys(Path(filename))
    except (OSError, ValueError, TypeError):
        # Do not echo file contents or key-parser details into startup logs.
        raise ValueError(
            "AWID_MEMBER_KEYS_FILE must name a nonempty JSON map of canonical team IDs to readable Ed25519 PEM key files"
        ) from None


def require_registered_certificates() -> bool:
    """Staged existence-required certificate verification (hosted anchoring).

    Controlled by ``AWEB_REQUIRE_REGISTERED_CERTIFICATES`` (default OFF).

    When ON, a team certificate that passes signature and revocation checks
    must ALSO exist at the AWID registry: an unregistered certificate is
    unrevocable (the revocation check can never name it), so once the hosted
    anchoring backfill has run, "not registered" becomes a verification
    failure rather than a pass-by-omission.

    Activation contract (docs/drafts/hosted-certificate-anchoring.md):
    this flag may be enabled only once the anchoring backfill's failure
    enumeration is EMPTY or every enumerated failure has an individual
    remediation completed (the emptiness gate). Unregistered-certificate
    gaps that do not self-heal escalate within the operational bound of
    three consecutive failed reconciliation cycles or 24 hours, whichever
    comes first. Flipping this ON in production is an ops act gated on the
    backfill report — enabling it before backfill locks out every
    pre-anchoring hosted member.

    Read from the environment at call time (like the rest of the settings)
    so the OFF path costs nothing and tests can toggle it per-case.
    """
    return _env_bool("AWEB_REQUIRE_REGISTERED_CERTIFICATES")


def member_standing_key_pins() -> dict[str, bytes]:
    """Configured registry key pins for member standing, by issuer origin.

    ``AWEB_STANDING_KEY_PINS`` is a JSON object mapping a canonical HTTPS
    registry origin to its Ed25519 did:key. A pin takes precedence over the
    registry's signing-key route and is never replaced. Invalid configuration
    refuses startup.
    """
    raw = os.environ.get("AWEB_STANDING_KEY_PINS", "").strip()
    if not raw:
        return {}
    from awid.did import public_key_from_did
    from awid.external_authority import canonical_registry_origin

    try:
        configured = json.loads(raw)
        if not isinstance(configured, dict):
            raise ValueError("not an object")
        pins = {}
        for origin, did_key in configured.items():
            if canonical_registry_origin(origin) != origin or not origin.startswith(
                "https://"
            ):
                raise ValueError("origin is not a canonical HTTPS registry origin")
            pins[origin] = public_key_from_did(did_key)
        return pins
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "AWEB_STANDING_KEY_PINS must map canonical HTTPS registry origins to Ed25519 did:key values"
        ) from exc


def require_member_standing() -> bool:
    """The server-wide member standing cutover (docs/team-auth-envelope-v2.md).

    Controlled by ``AWEB_MEMBER_STANDING`` (default OFF). When ON, every
    ordinary team-certificate request must carry a registry standing
    statement, checked against this process's applied feed, and the
    per-request registry certificate standing check does not run. There is
    no per-team or per-route switch. Turn it on across the serving fleet only
    after registry issuance is usable and the consumer is qualified.
    """
    return _env_bool("AWEB_MEMBER_STANDING")


def enforce_team_key_pins() -> bool:
    """Staged enforcement of team-key pins (aweb.team_key_pins).

    Controlled by ``AWEB_ENFORCE_TEAM_KEY_PINS`` (default OFF). When the
    registry's own act names a different key than the one it serves, the pin
    stays and the pinned key is used in both modes (``team_key_pin_kept``).
    Otherwise a registry key that differs from the pinned key, with no
    namespace-controller act moving the pin, is logged as
    ``team_key_pin_mismatch`` with ``enforced=false`` or ``enforced=true``.
    OFF serves the registry's key and moves the pin to it
    (``team_key_pin_moved_without_act``), so the mismatches can be counted and
    re-attested; ON refuses with 401 ``team_key_unverified``. Turning it ON
    while admitted teams still have mismatched pins locks those teams out until
    their namespace controller re-attests (rotates to the current key).

    Read from the environment at call time so tests can toggle it per case.
    """
    return _env_bool("AWEB_ENFORCE_TEAM_KEY_PINS")


def get_public_origin() -> str:
    """Resolve only the public endpoint, without loading infrastructure settings."""
    return canonical_server_origin(
        os.getenv("AWEB_PUBLIC_ORIGIN")
        or f"http://localhost:{int(os.getenv('AWEB_PORT', '8000'))}"
    )


APP_GRANT_MAX_AGE_CEILING_SECONDS = 60
_POSITIVE_DECIMAL = re.compile(r"[1-9][0-9]*")


def get_app_grant_max_age_seconds() -> int:
    """How long an app may reuse a grant answer, from ``AWEB_APP_GRANT_MAX_AGE_SECONDS``.

    Default and ceiling are 60 seconds. It is also the staleness bound that
    hook activation pads with, so a value outside 1..60 is refused rather
    than clamped.
    """
    value = os.getenv(
        "AWEB_APP_GRANT_MAX_AGE_SECONDS", str(APP_GRANT_MAX_AGE_CEILING_SECONDS)
    )
    if (
        not _POSITIVE_DECIMAL.fullmatch(value)
        or int(value) > APP_GRANT_MAX_AGE_CEILING_SECONDS
    ):
        raise ValueError(
            f"AWEB_APP_GRANT_MAX_AGE_SECONDS must be a whole number of seconds from 1 to "
            f"{APP_GRANT_MAX_AGE_CEILING_SECONDS}, got {value!r}"
        )
    return int(value)


# A kid as hook events carry it (the hook event envelope's kid rule).
_HOOK_KID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HOOK_PRODUCER_KEY_FIELDS = frozenset({"kid", "did_key", "valid_from", "valid_until"})


@dataclass(frozen=True)
class HookProducerKey:
    """A public key the core hook producer signs or signed events with.

    ``valid_until`` is None while the key has no end; retired keys stay listed
    so events they signed keep verifying."""

    kid: str
    did_key: str
    valid_from: str
    valid_until: str | None


def get_hook_producer_keys() -> tuple[HookProducerKey, ...]:
    """The core hook producer's public keys, from ``AWEB_HOOK_PRODUCER_KEYS``.

    The value is a JSON list of ``{kid, did_key, valid_from, valid_until}``,
    times as ``YYYY-MM-DDTHH:MM:SSZ`` and ``valid_until`` null for a key with no
    end. Unset means no keys. Anything malformed is refused, so the server does
    not start with a key list consumers would read differently.
    """
    raw = os.getenv("AWEB_HOOK_PRODUCER_KEYS")
    if raw is None or not raw.strip():
        return ()
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("AWEB_HOOK_PRODUCER_KEYS must be a JSON list") from exc
    if not isinstance(entries, list):
        raise ValueError("AWEB_HOOK_PRODUCER_KEYS must be a JSON list")
    keys = tuple(_hook_producer_key(entry) for entry in entries)
    kids = [key.kid for key in keys]
    if len(set(kids)) != len(kids):
        raise ValueError("AWEB_HOOK_PRODUCER_KEYS lists a kid more than once")
    return keys


def _hook_producer_key(entry: object) -> HookProducerKey:
    if not isinstance(entry, dict) or set(entry) != _HOOK_PRODUCER_KEY_FIELDS:
        raise ValueError(
            "each AWEB_HOOK_PRODUCER_KEYS entry has exactly kid, did_key, valid_from and valid_until"
        )
    kid, did_key, valid_from, valid_until = (
        entry["kid"],
        entry["did_key"],
        entry["valid_from"],
        entry["valid_until"],
    )
    if not isinstance(kid, str) or not _HOOK_KID.fullmatch(kid):
        raise ValueError(f"AWEB_HOOK_PRODUCER_KEYS: invalid kid {kid!r}")
    if not isinstance(did_key, str) or not _is_ed25519_did_key(did_key):
        raise ValueError(f"AWEB_HOOK_PRODUCER_KEYS: kid {kid} has an invalid did_key")
    starts = _key_time(kid, "valid_from", valid_from)
    if valid_until is not None and _key_time(kid, "valid_until", valid_until) <= starts:
        raise ValueError(f"AWEB_HOOK_PRODUCER_KEYS: kid {kid} ends before it starts")
    return HookProducerKey(
        kid=kid, did_key=did_key, valid_from=valid_from, valid_until=valid_until
    )


def _is_ed25519_did_key(value: str) -> bool:
    try:
        return did_from_public_key(public_key_from_did(value)) == value
    except ValueError:
        return False


def _key_time(kid: str, name: str, value: object) -> datetime:
    try:
        return parse_utc_seconds(value)
    except ValueError as exc:
        raise ValueError(
            f"AWEB_HOOK_PRODUCER_KEYS: kid {kid} {name} must be YYYY-MM-DDTHH:MM:SSZ"
        ) from exc


def _url_from_environment_or_file(
    variable: str, fallback: str, file_variable: str, what: str
) -> str:
    """The URL from its environment variable, or the whole content of the file
    the file variable names, read with the shared key-file checks. The file
    holds a password, so no error repeats its content."""
    url = os.getenv(variable) or os.getenv(fallback) or ""
    path = os.getenv(file_variable, "").strip()
    if not path:
        return url
    if url:
        raise ValueError(
            f"{file_variable} is set together with {variable} or {fallback}; set one"
        )
    try:
        url = read_key_file(Path(path)).decode("utf-8").strip()
    except (OSError, ValueError):
        url = ""
    if not url:
        raise ValueError(
            f"{file_variable} must name a readable file that holds the {what}"
        )
    return url


def get_presence_ttl_seconds() -> int:
    """Read the shared heartbeat window (docs/aweb-sot.md:1199–1205).

    Default is thirty minutes; deployments may configure the presence TTL.
    """
    presence_ttl_str = os.getenv("AWEB_PRESENCE_TTL_SECONDS", "1800")
    try:
        presence_ttl = int(presence_ttl_str)
    except ValueError as exc:
        raise ValueError(
            f"AWEB_PRESENCE_TTL_SECONDS must be a valid integer, got '{presence_ttl_str}'"
        ) from exc
    if presence_ttl < 10:
        raise ValueError("AWEB_PRESENCE_TTL_SECONDS must be at least 10")
    return presence_ttl


def get_database_pool_sizes(
    *, uses_transaction_pooler: bool
) -> tuple[Optional[int], Optional[int]]:
    """The bounds of the pool the standalone server opens; None keeps pgdbm's
    default for that side. A server that borrows its host's pool never reads
    them."""
    return pool_sizes_from_env(
        "AWEB_DATABASE_MIN_CONNECTIONS",
        "AWEB_DATABASE_MAX_CONNECTIONS",
        uses_transaction_pooler=uses_transaction_pooler,
    )


def get_settings() -> Settings:
    """
    Load settings from environment at call time.

    Uses `AWEB_*` settings, falling back to unprefixed infrastructure vars where
    that keeps deployment wiring simple.
    """
    database_url = _url_from_environment_or_file(
        "AWEB_DATABASE_URL", "DATABASE_URL", "AWEB_DATABASE_URL_FILE", "database URL"
    )
    if not database_url:
        raise ValueError(
            "DATABASE_URL, AWEB_DATABASE_URL or AWEB_DATABASE_URL_FILE is required. "
            "Example: postgresql://user:pass@localhost:5432/aweb"
        )

    redis_url = (
        _url_from_environment_or_file(
            "AWEB_REDIS_URL", "REDIS_URL", "AWEB_REDIS_URL_FILE", "Redis URL"
        )
        or "redis://localhost:6379/0"
    )

    port_str = os.getenv("AWEB_PORT", "8000")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(
            f"AWEB_PORT must be a valid integer, got '{port_str}'"
        ) from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"AWEB_PORT must be between 1 and 65535, got {port}")

    presence_ttl = get_presence_ttl_seconds()

    service_token = get_awid_service_token()
    member_keys = get_awid_member_signing_keys()
    if service_token is None and not member_keys:
        raise ValueError(
            "AWID_SERVICE_TOKEN or AWID_MEMBER_KEYS_FILE is required for private-team reads. "
            "Customer servers configure ordinary member key files. Registry operators can "
            "generate a token with `openssl rand -hex 32` and configure the same value on aweb and AWID."
        )

    return Settings(
        host=os.getenv("AWEB_HOST", "0.0.0.0"),
        port=port,
        log_level=os.getenv("AWEB_LOG_LEVEL", "info"),
        reload=os.getenv("AWEB_RELOAD", "false").lower() == "true",
        redis_url=redis_url,
        database_url=database_url,
        database_uses_transaction_pooler=_env_bool(
            "AWEB_DATABASE_USES_TRANSACTION_POOLER",
            "DATABASE_USES_TRANSACTION_POOLER",
        ),
        database_statement_cache_size=_env_optional_int(
            "AWEB_DATABASE_STATEMENT_CACHE_SIZE",
            "DATABASE_STATEMENT_CACHE_SIZE",
        ),
        presence_ttl_seconds=presence_ttl,
        awid_registry_url=get_awid_registry_url(),
        registry_discovery=get_registry_discovery(),
        awid_service_token=service_token,
        awid_member_signing_keys=member_keys,
        public_origin=get_public_origin(),
        dashboard_jwt_secret=os.getenv("AWEB_DASHBOARD_JWT_SECRET", ""),
        require_registered_certificates=require_registered_certificates(),
        app_grant_max_age_seconds=get_app_grant_max_age_seconds(),
        hook_producer_keys=get_hook_producer_keys(),
        app_internal_origins=get_app_internal_origins(),
        federation_outbound=parse_federation_outbound(
            os.getenv(FEDERATION_OUTBOUND_SETTING)
        ),
    )
