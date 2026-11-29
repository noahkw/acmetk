import logging
import typing

import acme.messages
import josepy

from acmetk.client.challenge_solver import ChallengeSolver
from acmetk.models import ChallengeType, IdentifierType
from acmetk.models.messages import DNSPERSIST01
from acmetk.plugin_base import PluginRegistry
from acmetk.util import DNS01ChallengeHelper, base64url

logger = logging.getLogger(__name__)

"""
This module contains a DNS challenge solver for dns-persist-01 challenges
"""

log = logging.getLogger("acmetk.plugins.persist_solver")


@PluginRegistry.register_plugin("persist")
class DNSPersistClient(DNS01ChallengeHelper, ChallengeSolver):
    SUPPORTED_CHALLENGES = frozenset([ChallengeType.DNS_PERSIST_01])
    SUPPORTED_IDENTIFIERS = frozenset([IdentifierType.DNS])

    class Config(DNS01ChallengeHelper.Config, ChallengeSolver.Config):
        type: typing.Literal["persist"] = "persist"

    def __init__(self, cfg: Config):
        super().__init__(cfg=cfg, helper=cfg)
        self.__c = cfg

    async def possible_challenge(
        self, identifier: acme.messages.Identifier, challenge: acme.messages.ChallengeBody
    ) -> bool:
        if await super().possible_challenge(identifier, challenge) is False:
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

        key = base64url.encode(self._client._private_key.thumbprint()).decode()
        r = await self.query_dnspersist01_records(
            identifier.value, key, self._client._account.kid, c.issuer_domain_names
        )
        return r is not None

    async def complete_challenge(
        self,
        key: josepy.jwk.JWK,
        identifier: acme.messages.Identifier,
        challenge: acme.messages.ChallengeBody,
    ):
        return True

    async def cleanup_challenge(
        self,
        key: josepy.jwk.JWK,
        identifier: acme.messages.Identifier,
        challenge: acme.messages.ChallengeBody,
    ):
        return True

    async def validate_challenge(self, identifier: acme.messages.Identifier, challenge: acme.messages.ChallengeBody):
        key = base64url.encode(self._client._private_key.thumbprint()).decode()
        r: DNS01ChallengeHelper.PersistRecord = await self.query_dnspersist01_records(
            identifier.value, key, self._client._account.kid, challenge.chall.issuer_domain_names
        )

        if r.name == identifier.value:
            """R = A"""
            obj = None
        else:
            obj = {"ancestorDomain": r.name}

        return await self._client.challenge_validate(challenge, obj=obj)
