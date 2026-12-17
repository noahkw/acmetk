import logging
import typing

import acme.messages
import josepy

from acmetk.client.challenge_solver import ChallengeResponse, ChallengeSolver
from acmetk.dnshelper import DNSHelper, PersistRecord
from acmetk.models import ChallengeType, IdentifierType
from acmetk.models.messages import DNSPERSIST01, DNSPERSIST01Response
from acmetk.plugin_base import PluginRegistry
from acmetk.util import thumbprint

logger = logging.getLogger(__name__)

"""
This module contains a DNS challenge solver for dns-persist-01 challenges
"""

log = logging.getLogger("acmetk.plugins.persist_solver")


@PluginRegistry.register_plugin("persist")
class DNSPersistClient(DNSHelper, ChallengeSolver):
    SUPPORTED_CHALLENGES = frozenset([ChallengeType.DNS_PERSIST_01])
    SUPPORTED_IDENTIFIERS = frozenset([IdentifierType.DNS, IdentifierType.IP])

    class Config(DNSHelper.Config, ChallengeSolver.Config):
        type: typing.Literal["persist"] = "persist"

    def __init__(self, cfg: Config):
        super().__init__(cfg=cfg, helper=cfg)
        self.__c = cfg

    async def possible_challenge(
        self,
        identifier: acme.messages.Identifier,
        challenge: acme.messages.ChallengeBody,
        wildcard: bool,
    ) -> bool:
        if await super().possible_challenge(identifier, challenge, wildcard) is False:
            return False

        c: DNSPERSIST01 = challenge.chall
        if not (0 < len(c.issuer_domain_names) <= 10):
            return False

        #        from ..models.messages import
        #        assert isinstance(challenge.chall, )

        for idn in c.issuer_domain_names:
            if len(idn) > 253:
                """Each domain name MUST NOT exceed 253 octets in length."""
                return False

            if idn.lower() != idn:
                """2. All characters MUST be lowercase."""
                return False

            if idn.endswith("."):
                """3. The domain name MUST NOT have a trailing dot."""
                return False

        key = thumbprint(self._client._private_key)
        r = await self.query_dnspersist01_records(
            IdentifierType(identifier.typ.name),
            identifier.value,
            wildcard,
            key,
            self._client._account.kid,
            c.issuer_domain_names,
        )
        return r is not None

    async def complete_challenge(
        self,
        key: josepy.jwk.JWK,
        identifier: acme.messages.Identifier,
        challenge: acme.messages.ChallengeBody,
        wildcard: bool,
    ):
        return True

    async def cleanup_challenge(
        self,
        key: josepy.jwk.JWK,
        identifier: acme.messages.Identifier,
        challenge: acme.messages.ChallengeBody,
        wildcard: bool,
    ):
        return True

    async def validate_challenge(
        self,
        identifier: acme.messages.Identifier,
        challenge: acme.messages.ChallengeBody,
        wildcard: bool,
    ):
        key = thumbprint(self._client._private_key)
        typ = IdentifierType(identifier.typ.name)

        r: PersistRecord | None = await self.query_dnspersist01_records(
            typ,
            identifier.value,
            wildcard,
            key,
            self._client._account.kid,
            challenge.chall.issuer_domain_names,
        )

        if typ == IdentifierType.DNS:
            #            if wildcard is False:
            #                value = identifier.value
            #            else:
            #                value = dns.name.from_text(identifier.value).parent().to_text(omit_final_dot=True)

            if r.name == identifier.value:
                """R = A"""
                obj = ChallengeResponse()
            else:
                obj = DNSPERSIST01Response(ancestorDomain=r.name)
        elif typ == IdentifierType.IP:
            obj = ChallengeResponse()

        return await self._client.challenge_validate(challenge, response=obj)
