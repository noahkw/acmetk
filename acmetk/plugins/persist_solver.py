import datetime
import logging
import typing
from typing import Literal

import acme.messages
from pydantic import Field

from acmetk.client.challenge_solver import ChallengeSolver
from acmetk.models.messages import DNSPERSIST01
from acmetk.plugin_base import PluginRegistry
from acmetk.util import DNS01ChallengeHelper

logger = logging.getLogger(__name__)

"""
This module contains a DNS challenge solver for dns-persist-01 challenges
"""


class Record:
    def __init__(
        self,
        issuer_domain_name: str,
        accounturi: str,
        policy: str | None = None,
        persistUntil: datetime.datetime | None = None,
    ):
        self.issuer_domain_name: str = issuer_domain_name
        self.accounturi: str = accounturi
        self.policy: Literal["wildcard"] | None = policy
        self.persistUntil: datetime.datetime | None = persistUntil

    @classmethod
    def from_text(cls, data: str):
        parameters: dict[str, str] = {}
        issuer_domain_name: str
        parameters_: list[str]

        # https://www.rfc-editor.org/rfc/rfc8659.html#section-4.2

        issuer_domain_name, *parameters_ = data.split(";")

        for p in parameters_:
            assert "=" in p
            tag, _, value = p.partition("=")
            t, v = tag.strip(), value.strip()
            match t:
                case "accounturi":
                    parameters[t] = v
                case "persistUntil":
                    parameters[t] = datetime.datetime.fromisoformat(int(v))
                case "policy":
                    if v == "wildcard":
                        parameters[t] = v
                case _:
                    pass
        return cls(issuer_domain_name.strip(), **parameters)

    def __repr__(self):
        return f"<Record {self.issuer_domain_name} {' '.join([f'{k}={v}' for k, v in self.values.items()])}>"


@PluginRegistry.register_plugin("persist")
class DNSPersistClient(ChallengeSolver):
    class Config(ChallengeSolver.Config):
        type: typing.Literal["persist"] = "persist"
        server: str
        dns_servers: list[str] = Field(default_factory=lambda: list(DNS01ChallengeHelper.DEFAULT_DNS_SERVERS))

    def __init__(self, cfg: Config):
        self.__c = cfg

    async def possible_challenge(
        self, identifier: acme.messages.Identifier, challenge: acme.messages.ChallengeBody
    ) -> bool:
        if super().possible_challenge(identifier, challenge) is False:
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

            if not idn.endswith("."):
                """3. The domain name MUST NOT have a trailing dot."""
                return False
