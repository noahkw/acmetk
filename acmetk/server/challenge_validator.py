import abc
import asyncio
import contextlib
import hashlib
import ipaddress
import itertools
import logging
import random
import ssl
import string
import typing

import acme.messages
import aiohttp.web
import dns.asyncresolver
import dns.exception
import pydantic_settings
import yarl
from acme.challenges import ChallengeResponse, DNS01Response, HTTP01Response
from cryptography import x509
from pydantic import Field

from acmetk.dnshelper import DNSHelper
from acmetk.models import Challenge, ChallengeType, IdentifierType
from acmetk.models.messages import DNSPERSIST01Response, TLSALPN01Response
from acmetk.plugin_base import PluginRegistry

logger = logging.getLogger(__name__)


class CouldNotValidateChallenge(Exception):
    """Exception that is raised when any given challenge could not be validated."""

    def __init__(self, code, *args, detail=None):
        super().__init__(*args)
        self.code = code
        self.detail = detail

    def to_acme_error(self):
        return acme.messages.Error.with_code(
            self.code,
            title="Challenge validation failed",
            detail=self.detail,
        )


class ChallengeValidator(abc.ABC):
    """An abstract base class for challenge validator clients.

    All challenge validator implementations must implement the method :func:`validate_challenge`
    that validates the given challenge.
    Implementations must also be registered with the plugin registry via
    :meth:`~acmetk.plugin_base.PluginRegistry.register_plugin`, so that the CLI script knows which configuration
    option corresponds to which challenge validator class.
    """

    SUPPORTED_CHALLENGES: typing.Iterable[ChallengeType]
    """The types of challenges that the challenge validator implementation supports."""

    class Config(pydantic_settings.BaseSettings):
        type: typing.Literal["invalid"] = "invalid"

    _c: Config

    def __init__(self, cfg: Config, **kwargs):
        super().__init__(**kwargs)
        assert isinstance(cfg, ChallengeValidator.Config)
        self._c = cfg

    @abc.abstractmethod
    async def validate_challenge(
        self, challenge: Challenge, response: ChallengeResponse, request: aiohttp.web.Request | None = None
    ):
        """Validates the given challenge.

        This method should attempt to validate the given challenge and
        raise a :class:`CouldNotValidateChallenge` exception if the validation failed.

        :param challenge: The challenge to be validated
        :param response: The validation payload
        :param request:
        :raises: :class:`CouldNotValidateChallenge` If the validation failed
        """


@PluginRegistry.register_plugin("http01")
class Http01ChallengeValidator(ChallengeValidator):
    DEFAULT_PORT: int = 80
    """Default http port."""

    SUPPORTED_CHALLENGES = frozenset([ChallengeType.HTTP_01])
    """The types of challenges that the validator supports."""

    class Config(ChallengeValidator.Config):
        type: typing.Literal["http01"] = "http01"

        port: int = Field(default_factory=lambda: Http01ChallengeValidator.DEFAULT_PORT)
        """Choosing the port is required for unit testing."""

    _c: Config

    def __init__(self, cfg: ChallengeValidator.Config) -> None:
        super().__init__(cfg=cfg)

    async def validate_challenge(
        self, challenge: Challenge, response: HTTP01Response, request: aiohttp.web.Request | None = None
    ):
        """Validates the given challenge.

        This method takes a challenge of :class:`ChallengeType` *HTTP_01*
        and validates according to it.

        :param challenge: The challenge to be validated
        :param response: The validation payload
        :param request:

        :raises: :class:`CouldNotValidateChallenge` If the validation failed
        """
        identifier = challenge.authorization.identifier.value
        logger.debug(
            "Validating %s challenge %s for identifier %s",
            challenge.type,
            challenge.challenge_id,
            identifier,
        )

        try:
            async with aiohttp.ClientSession() as session:
                url = yarl.URL(f"http://{identifier}/.well-known/acme-challenge/{challenge.token}")
                if self._c.port != self.DEFAULT_PORT:
                    url = url.with_port(self._c.port)
                logger.info(
                    "Validating %s challenge %s at %s",
                    challenge.type,
                    challenge.challenge_id,
                    url,
                )
                async with session.get(url) as resp:
                    if resp.status != 200:
                        raise CouldNotValidateChallenge(
                            code="unauthorized",
                            detail=f"Validation of challenge {challenge.challenge_id} failed; "
                            + f"http_status {resp.status}",
                        )
                    data = await resp.text()
                    if data != challenge.keyAuthorization:
                        raise CouldNotValidateChallenge(
                            code="incorrectResponse",
                            detail=f"Validation of challenge {challenge.challenge_id} failed; "
                            + f"token mismatch {challenge.keyAuthorization} != {data}",
                        )
        except CouldNotValidateChallenge:
            raise
        except Exception as e:
            raise CouldNotValidateChallenge(
                code="connection", detail=f"Validation of challenge {challenge.challenge_id} failed; {e!s}"
            ) from e


@PluginRegistry.register_plugin("tlsalpn01")
class TLSALPN01ChallengeValidator(ChallengeValidator):
    DEFAULT_PORT: int = 443
    """Default https port."""

    PE_ACMEIDENTIFIER = "1.3.6.1.5.5.7.1.31"
    """OID for the Certificate Extension"""

    SUPPORTED_CHALLENGES = frozenset([ChallengeType.TLS_ALPN_01])
    """The types of challenges that the validator supports."""

    class Config(ChallengeValidator.Config):
        type: typing.Literal["tlsalpn01"] = "tlsalpn01"
        port: int = Field(default_factory=lambda: TLSALPN01ChallengeValidator.DEFAULT_PORT)
        """Choosing the port is required for unit testing."""

    _c: Config

    def __init__(self, cfg: ChallengeValidator.Config) -> None:
        super().__init__(cfg=cfg)

    async def validate_challenge(
        self, challenge: Challenge, response: TLSALPN01Response, request: aiohttp.web.Request | None = None
    ):
        """Validates the given challenge.

        This method takes a challenge of :class:`ChallengeType` *HTTP_01*
        and validates according to it.

        :param request:
        :param challenge: The challenge to be validated
        :param response: The validation payload
        :raises: :class:`CouldNotValidateChallenge` If the validation failed
        """
        identifier = challenge.authorization.identifier.value
        logger.debug(
            "Validating %s challenge %s for identifier %s",
            challenge.type,
            challenge.challenge_id,
            identifier,
        )

        try:
            ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
            ctx.set_alpn_protocols(["acme-tls/1"])
            ctx.minimum_version, ctx.maximum_version = (
                ssl.TLSVersion.TLSv1_2,
                ssl.TLSVersion.TLSv1_3,
            )
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            logger.debug("Connecting to %s:%d", identifier, self._c.port)

            _reader, writer = await asyncio.wait_for(asyncio.open_connection(identifier, self._c.port, ssl=ctx), 20)

            cert: x509.Certificate = x509.load_der_x509_certificate(
                writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            )

            logger.debug("The server certificate is %s", cert.subject.rfc4514_string())

            ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(self.PE_ACMEIDENTIFIER))
            value: bytes = ext.value.value[2:]
            expect = hashlib.sha256(challenge.keyAuthorization.encode()).digest()
            if value != expect:
                raise ValueError((expect.hex(sep=":"), value.hex(sep=":")))
        except (OSError, ssl.SSLError) as e0:
            raise CouldNotValidateChallenge(
                code="connection", detail=f"Validation of challenge {challenge.challenge_id} failed; {e0}"
            ) from e0
        except ValueError as e1:
            raise CouldNotValidateChallenge(
                code="incorrectResponse", detail=f"Validation of challenge {challenge.challenge_id} failed; {e1}"
            ) from e1


@PluginRegistry.register_plugin("dns01")
class DNS01ChallengeValidator(DNSHelper, ChallengeValidator):
    SUPPORTED_CHALLENGES = frozenset([ChallengeType.DNS_01])
    """The types of challenges that the validator supports."""

    class Config(ChallengeValidator.Config, DNSHelper.Config):
        type: typing.Literal["dns01"] = "dns01"

    _c: Config

    def __init__(self, cfg: "DNS01ChallengeValidator.Config") -> None:
        super().__init__(cfg=cfg, helper=cfg)

    async def validate_challenge(
        self, challenge: Challenge, response: DNS01Response, request: aiohttp.web.Request | None = None
    ):
        """Validates the given challenge.

        This method takes a challenge of :class:`ChallengeType` *DNS_01*
        and validates according to it.

        :param request:
        :param challenge: The challenge to be validated
        :param response: The validation response payload
        :raises: :class:`CouldNotValidateChallenge` If the validation failed
        """
        name = challenge.authorization.identifier.value

        logger.debug(
            "Validating %s challenge %s for identifier %s",
            challenge.type,
            challenge.challenge_id,
            name,
        )

        try:
            done, missing = await self.query_dns01_records(name, challenge.keyAuthorization)
        except* dns.exception.DNSException as eg:
            raise CouldNotValidateChallenge(code="dns", detail=f"DNS query for {name} failed.") from eg

        if done is False:
            raise CouldNotValidateChallenge(
                code="dns",
                detail=f"Validation of challenge {challenge.challenge_id} failed; record is missing on {missing}",
            )


@PluginRegistry.register_plugin("dnspersist01")
class DNSPERSIST01ChallengeValidator(DNSHelper, ChallengeValidator):
    SUPPORTED_CHALLENGES = frozenset([ChallengeType.DNS_PERSIST_01])
    """The types of challenges that the validator supports."""

    class Config(ChallengeValidator.Config, DNSHelper.Config):
        type: typing.Literal["dnspersist01"] = "dnspersist01"
        issuerDomainNames: list[str]

    _c: Config

    def __init__(self, cfg: "DNSPERSIST01ChallengeValidator.Config") -> None:
        super().__init__(cfg=cfg, helper=cfg)

    async def validate_challenge(
        self, challenge: Challenge, response: DNSPERSIST01Response, request: aiohttp.web.Request | None = None
    ):
        """Validates the given challenge.

        This method takes a challenge of :class:`ChallengeType` *DNS_01*
        and validates according to it.

        :param request:
        :param challenge: The challenge to be validated
        :param response: The validation response
        :raises: :class:`CouldNotValidateChallenge` If the validation failed
        """
        assert request
        identifier = challenge.authorization.identifier
        domain_name = identifier.value

        logger.debug(
            "Validating %s challenge %s for identifier %s",
            challenge.type,
            challenge.challenge_id,
            domain_name,
        )
        from acmetk.server import AcmeServerBase
        from acmetk.util import thumbprint, url_for

        persist = request.app[AcmeServerBase.ServerKey].persist

        account_URL = url_for(request, "accounts", account_id=str(challenge.account_of.account_id))
        key = thumbprint(challenge.account_of.key)

        match identifier.type:
            case IdentifierType.DNS:
                if challenge.authorization.wildcard:
                    assert not domain_name.startswith("*.")
                #                    domain_name = domain_name[2:]

                if response.ancestorDomain is not None:
                    try:
                        domain = dns.name.from_text(response.ancestorDomain)
                    except (TypeError, dns.exception.DNSException) as e:
                        raise CouldNotValidateChallenge(code="malformed", detail=f"ancestorDomain: {e}") from e
                    # "" parses as the root, which is an ancestor of everything
                    if (
                        domain == dns.name.root
                        or domain == (oth := dns.name.from_text(domain_name))
                        or not domain.is_superdomain(oth)
                    ):
                        raise CouldNotValidateChallenge(
                            code="malformed",
                            detail=f"ancestorDomain '{domain.to_text(omit_final_dot=True)}' is not an ancestor of '{domain_name}'.",
                        )
                else:
                    domain = dns.name.from_text(domain_name)
                domain = dns.name.from_text("_validation-persist", origin=domain)
            case IdentifierType.IP:
                if response.ancestorDomain is not None:
                    raise CouldNotValidateChallenge(
                        code="malformed",
                        detail="ancestorDomain is not valid for IP records.",
                    )
                domain_name = ipaddress.ip_address(domain_name).reverse_pointer
                domain = dns.name.from_text(domain_name)
                domain = dns.name.from_text("_ip-validation-persist", origin=domain)
            case _:
                raise ValueError(challenge.authorization.identifier.type)

        from acmetk.dnshelper import PersistDigest, PersistRecord, Resolver, TXTRecord

        try:
            records: list[dict[Resolver, TXTRecord]] = await self._query_dnspersist01_records([domain])
        except* dns.exception.DNSException as eg:
            raise CouldNotValidateChallenge(code="dns", detail=f"DNS query for {domain} failed.") from eg
        txtrecords: dict[str, list[PersistRecord]] = await self._process_dnspersist01_records(records)

        pd = PersistDigest(domain_name, key, account_URL)
        r = self._validate_dnspersist01_records(
            identifier.type, domain_name, pd, persist.issuerDomainNames, challenge.authorization.wildcard, txtrecords
        )
        if r is None:
            raise CouldNotValidateChallenge(code="incorrectResponse", detail="No valid records identified.")
        if r.persistUntil is not None:
            # the authorization must not outlive the record it was validated with
            challenge.authorization.expires = min(challenge.authorization.expires, r.persistUntil)


@PluginRegistry.register_plugin("requestipdns")
class RequestIPDNSChallengeValidator(ChallengeValidator):
    """Validator for the Request IP DNS challenge.

    This validator does not actually validate a challenge defined by
    the ACME protocol. Instead, it checks whether the corresponding
    authorization's identifier resolves to the IP that the validation
    request is being made from by checking for a A/AAAA record.
    """

    SUPPORTED_CHALLENGES = frozenset([ChallengeType.DNS_01, ChallengeType.HTTP_01])
    """The types of challenges that the validator supports."""

    class Config(ChallengeValidator.Config):
        type: typing.Literal["requestipdns"]

    _c: Config

    async def _query_record(self, name: str, type_: typing.Literal["A", "AAAA"]):
        resolved_ips = []

        with contextlib.suppress(dns.asyncresolver.NXDOMAIN, dns.asyncresolver.NoAnswer):
            resp = await dns.asyncresolver.resolve(name, type_)
            resolved_ips.extend([ipaddress.ip_address(record.address) for record in resp.rrset.items])

        return resolved_ips

    async def query_records(self, name: str) -> set[str]:
        """Queries DNS A and AAAA records.

        :param name: Name of the A/AAAA record to query.
        :return: Set of IPs that the A/AAAA records resolve to.
        """
        resolved_ips = [await self._query_record(name, type_) for type_ in ("A", "AAAA")]

        return set(itertools.chain.from_iterable(resolved_ips))

    async def validate_challenge(
        self, challenge: Challenge, response: ChallengeResponse, request: aiohttp.web.Request | None = None
    ):
        """Validates the given challenge.

        This method takes a challenge of :class:`ChallengeType` *DNS_01* or *HTTP_01*
        and does not actually validate that challenge, but instead checks whether the corresponding
        authorization's identifier resolves to the IP address that the validation request is being made from.

        :param request:
        :param response:
        :param challenge: The challenge to be validated
        :raises: :class:`CouldNotValidateChallenge` If the validation failed
        """
        identifier = challenge.authorization.identifier.value
        logger.debug(
            "Validating %s challenge %s for identifier %s by requestipdns",
            challenge.type,
            challenge.challenge_id,
            identifier,
        )

        """Wildcard validation …
        Resolve some names
        """
        if challenge.authorization.wildcard:
            identifier = identifier[2:]
            names = ["www", "mail", "smtp", "gitlab"]
            rnames = ["".join([random.choice(string.ascii_lowercase) for j in range(i)]) for i in range(6)]
            names.extend(rnames)
            resolved = await asyncio.gather(*[self.query_records(f"{i}.{identifier}") for i in names])
            resolved_ips = set.intersection(*resolved)
        else:
            resolved_ips = await self.query_records(identifier)

        actual_ip = request["actual_ip"]
        if actual_ip not in resolved_ips:
            logger.debug(
                "Validation of challenge %s failed; %s does not resolve to IP %s. Resolved IPs: %s",
                challenge.challenge_id,
                identifier,
                actual_ip,
                resolved_ips,
            )

            raise CouldNotValidateChallenge(
                code="dns", detail=f"Identifier '{identifier}' does not resolve to host IP '{actual_ip}'."
            )


@PluginRegistry.register_plugin("dummy")
class DummyValidator(ChallengeValidator):
    """Does not do any validation and reports every challenge as valid."""

    SUPPORTED_CHALLENGES = frozenset(
        [ChallengeType.DNS_01, ChallengeType.HTTP_01, ChallengeType.TLS_ALPN_01, ChallengeType.DNS_PERSIST_01]
    )
    """The types of challenges that the validator supports."""

    class Config(ChallengeValidator.Config):
        type: typing.Literal["dummy"] = "dummy"
        issuerDomainNames: list[str] = Field(default_factory=lambda: ["nodefault"])

    _c: Config

    async def validate_challenge(
        self, challenge: Challenge, response: ChallengeResponse, request: aiohttp.web.Request | None = None
    ):
        """Does not validate the given challenge.

        Instead, this method only logs the mock validation attempt and pauses
        execution for one second.

        :param challenge: The challenge to be validated
        :param response:
        :param request:

        """
        identifier = challenge.authorization.identifier.value
        logger.debug(
            "Validating %s challenge %s for identifier %s (not)",
            challenge.type,
            challenge.challenge_id,
            identifier,
        )

        # await asyncio.sleep(1)
