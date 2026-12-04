import asyncio
import contextlib
import typing

import dns.asyncresolver
import dns.resolver
from dns.asyncresolver import Resolver
from pydantic import Field
from pydantic_settings import BaseSettings

from acmetk.util import logger


class TXTRecord(typing.NamedTuple):
    name: str
    values: set[str]


class DNSHelper:
    """Baseclass for DNS Challenge Solvers & Validators

    Provides the methods to query the TXT records and wait for the propagation to succeed
    """

    SUPPORTED_CHALLENGES = frozenset()
    """The types of challenges that the solver supports."""

    POLLING_DELAY = 1.0
    """Time in seconds between consecutive DNS requests."""

    POLLING_TIMEOUT = 60.0 * 5
    """Time in seconds after which placing the TXT record is considered a failure."""

    DEFAULT_DNS_SERVERS: typing.ClassVar = ["1.1.1.1", "8.8.8.8"]
    """The DNS servers to use if none are specified during initialization."""

    DEFAULT_PORT: int = 53
    """Default DNS Port"""

    class Config(BaseSettings):
        dns_servers: list[str] = Field(default_factory=lambda: list(DNSHelper.DEFAULT_DNS_SERVERS))
        """
        The DNS servers to used to verify the DNS changes propagated.
        """
        polling_delay: float = Field(default_factory=lambda: DNSHelper.POLLING_DELAY)
        """
        Delay in seconds between consecutive DNS propagation queries.
        """
        polling_timeout: float = Field(default_factory=lambda: DNSHelper.POLLING_TIMEOUT)
        """
        Timeout in seconds after which placing the TXT record is considered a failure.
        """
        port: int = Field(default_factory=lambda: DNSHelper.DEFAULT_PORT)
        """
        Choosing the port is required for unit testing.
        """

    def __init__(self, helper: Config, **kwargs):
        super().__init__(**kwargs)

        if not DNSHelper.SUPPORTED_CHALLENGES:
            from acmetk.models.challenge import ChallengeType

            DNSHelper.SUPPORTED_CHALLENGES = frozenset([ChallengeType.DNS_01])

        self.__c: DNSHelper.Config = helper
        self._loop = asyncio.get_event_loop()
        self._resolvers = []

        for nameserver in helper.dns_servers:
            resolver = Resolver()
            resolver.port = helper.port
            resolver.nameservers = [nameserver]
            self._resolvers.append(resolver)

    @staticmethod
    async def _query_txt_record(resolver: Resolver, name: str) -> tuple[Resolver, TXTRecord]:
        """Queries a DNS TXT record.

        :param resolver: The DNS resolver to use.
        :param name: Name of the TXT record to query.
        :return: Set of strings stored in the TXT record.
        """
        txt_records = []

        with contextlib.suppress(dns.asyncresolver.NXDOMAIN, dns.asyncresolver.NoAnswer, dns.resolver.NoNameservers):
            resp = await resolver.resolve(name, "TXT")

            for records in resp.rrset.items:
                """concat txt record segments"""
                txt_records.extend(["".join(record.decode() for record in records.strings)])

        return resolver, TXTRecord(name, set(txt_records))

    async def _query_txt_records(self, name: str) -> dict[Resolver, TXTRecord]:
        tasks = []
        async with asyncio.TaskGroup() as tg:
            for resolver in self._resolvers:
                task = tg.create_task(self._query_txt_record(resolver, name))
                tasks.append(task)

        return dict(task.result() for task in tasks)

    async def _query_until_completed(self, name: str, text: str) -> None:
        """For ChallengeSolvers - wait until the change is propagated."""
        while True:
            done, missing = await self.query_dns01_records(name, text)
            if done is True:
                return
            logger.debug(f"{name} does not have TXT {text} yet. Retrying (name servers missing record: {missing})")
            await asyncio.sleep(self.__c.polling_delay)

    async def query_dns01_records(self, name: str, text: str) -> tuple[bool, set[str]]:
        records: dict[Resolver, TXTRecord] = await self._query_txt_records(name)
        missing: set[str] = set()
        resolver: Resolver
        record: TXTRecord
        for resolver, record in records.items():
            if text not in record.values:
                missing.add(str(resolver.nameservers[0]))

        if missing:
            return False, missing

        return True, missing
