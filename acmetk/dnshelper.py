import asyncio
import collections
import contextlib
import dataclasses
import hashlib
import typing
from datetime import datetime

import dns.asyncresolver
import dns.name
import dns.resolver
from pydantic import Field
from pydantic_settings import BaseSettings

from acmetk.util import base64url, logger


@dataclasses.dataclass(frozen=True)
class PersistDigest:
    domain_name: str
    key: str
    account_URL: str

    @staticmethod
    def _calc(
        alg: typing.Literal["sha-256", "sha-384", "sha-512", "sha3-256", "sha3-384", "sha3-512"],
        domain_name: str,
        key: str,
        account_URL: str,
    ) -> str:
        if alg not in frozenset(["sha-256", "sha-384", "sha-512", "sha3-256", "sha3-384", "sha3-512"]):
            raise ValueError(f"alg {alg} not supported")
        preimage = f"{chr(len(domain_name))}{domain_name}{key}{account_URL}"
        h = hashlib.new(alg)
        h.update(preimage.encode())
        hash = base64url.encode(h.digest()).decode()
        accountdigest = f"{alg}/{hash}"
        return accountdigest

    def verify(self, sig: str) -> bool:
        try:
            alg, _, _ = sig.partition("/")
            return self._calc(alg, self.domain_name, self.key, self.account_URL) == sig
        except Exception as e:
            logger.warning(f"verify failed {e}")
        return False


class PersistRecord:
    def __init__(
        self,
        name: str,
        issuer_domain_name: str,
        accountdigest: str,
        policy: str | None = None,
        persistUntil: datetime | None = None,
    ):
        self.name: str = name
        self.issuer_domain_name: str = issuer_domain_name
        self.accountdigest: str = accountdigest
        self.policy: typing.Literal["wildcard"] | None = policy
        self.persistUntil: datetime | None = persistUntil

    @classmethod
    def from_text(cls, name: str, data: str) -> typing.Self:
        parameters: dict[str, str | datetime] = {}
        issuer_domain_name: str
        parameters_: list[str]

        # https://www.rfc-editor.org/rfc/rfc8659.html#section-4.2

        issuer_domain_name, *parameters_ = data.split(";")

        for p in parameters_:
            assert "=" in p
            tag, _, value = p.partition("=")
            t, v = tag.strip(), value.strip()
            if t in parameters:
                """4.1. Validation Record Format

                Each of these recognized parameters MUST occur at most once within a single issue-value.
                If a recognized parameter occurs more than once, including with different casing,
                the CA MUST treat the record as malformed and reject it.
                """
                raise ValueError(f"{t} is duplicate")

            try:
                match t:
                    case "accountdigest":
                        parameters[t] = v
                    case "persistUntil":
                        parameters[t] = datetime.fromtimestamp(int(v))
                    case "policy":
                        if v == "wildcard":
                            parameters[t] = v
                    case "accounturi":
                        raise ValueError(f"{t} is invalid keyword")
                    case _:
                        pass
            except ValueError:  # noqa: TRY203
                raise
        if issuer_domain_name is None or "accountdigest" not in parameters or name is None:
            raise ValueError("missing values")
        return cls(name, issuer_domain_name.strip(), **parameters)

    def __repr__(self) -> str:
        return f"<PersistRecord {self.name} @{self.issuer_domain_name} {' '.join([f'{k}={getattr(self, k)}' for k in ['accountdigest', 'persistUntil', 'wildcard']])}>"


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
            resolver = dns.asyncresolver.Resolver()
            resolver.port = helper.port
            resolver.nameservers = [nameserver]
            self._resolvers.append(resolver)

    @staticmethod
    async def _query_txt_record(resolver: dns.asyncresolver.Resolver, name: str) -> tuple[str, tuple[str, set[str]]]:
        """Queries a DNS TXT record.

        :param resolver: The DNS resolver to use.
        :param name: Name of the TXT record to query.
        :return: Set of strings stored in the TXT record.
        """
        txt_records = []

        with contextlib.suppress(dns.asyncresolver.NXDOMAIN, dns.asyncresolver.NoAnswer, dns.resolver.NoNameservers):
            resp = await resolver.resolve(name, "TXT")

            for records in resp.rrset.items:
                txt_records.extend(["".join(record.decode() for record in records.strings)])

        return str(resolver.nameservers[0]), (name, set(txt_records))

    async def _query_txt_records(self, name: str) -> dict[str, tuple[str, set[str]]]:
        tasks = []
        async with asyncio.TaskGroup() as tg:
            for resolver in self._resolvers:
                task = tg.create_task(self._query_txt_record(resolver, name))
                tasks.append(task)

        result_set: list[tuple[str, tuple[str, set[str]]]] = [task.result() for task in tasks]
        record_sets: dict[str, tuple[str, set[str]]] = dict(result_set)
        return record_sets

    async def _query_until_completed(self, name: str, text: str) -> None:
        """For ChallengeSolvers - wait until the change is propagated."""
        while True:
            done, missing = await self.query_dns01_records(name, text)
            if done is True:
                return
            logger.debug(f"{name} does not have TXT {text} yet. Retrying (name servers missing record: {missing})")
            await asyncio.sleep(self.__c.polling_delay)

    async def query_dns01_records(self, name: str, text: str) -> tuple[bool, set[str]]:
        record_sets: dict[str, tuple[str, set[str]]] = await self._query_txt_records(name)
        missing = set()
        for resolver, (_, records) in record_sets.items():
            if text not in records:
                missing.add(resolver)

        if missing:
            return False, missing

        return True, missing

    async def query_dnspersist01_records(
        self, domain_name: str, key: str, account_URL: str, issuer_domain_names: list[str]
    ) -> PersistRecord | None:
        name_: dns.name.Name = dns.name.from_text(domain_name)
        wild: bool
        if name_.labels[0] == "*":
            wild = True
            name_ = name_.parent()
        else:
            wild = False

        tasks = []
        async with asyncio.TaskGroup() as tg:
            cn: dns.name.Name = name_
            for _ in range(len(name_.labels) - 1):
                task = tg.create_task(
                    self._query_txt_records(str(dns.name.from_text("_validation-persist", origin=cn).to_text()))
                )
                tasks.append(task)
                cn = cn.parent()

        results_list: list[dict[str, tuple[str, set[str]]]] = [x.result() for x in tasks]

        txtrecords: dict[str, list[PersistRecord]] = collections.defaultdict(list)

        for r in results_list:
            for name, values in r.values():
                if not values:
                    continue
                rs = []
                name = dns.name.from_text(name).parent().to_text(omit_final_dot=True)
                """drop _validation-persist."""

                for i in values:
                    try:
                        rs.append(PersistRecord.from_text(name, i))
                    except ValueError as e:
                        logger.warning(f"Ignore invalid dns-persists-01 record @{name}='{i}' ({e}).")
                        continue
                if rs:
                    txtrecords[name].extend(rs)

        for name, records in sorted(txtrecords.items(), key=lambda x: len(x[0])):
            for record in records:
                if record.issuer_domain_name not in issuer_domain_names:
                    # other ca
                    logger.warning(
                        f"_validation-persist. exist @ {name} for other authority {record.issuer_domain_name}"
                    )
                    continue
                if wild and record.policy != "wildcard":
                    # wildcard domain requires wildcard policy
                    logger.warning(f"_validation-persist. exist @ {name} but not a wildcard ({wild=})")
                    continue
                if name != domain_name and record.policy != "wildcard":
                    # domain mismatch - no wildcard
                    logger.warning(f"_validation-persist. exist @ {name} but not a wildcard")
                    continue

                if PersistDigest(domain_name, key, account_URL).verify(record.accountdigest) is False:
                    if PersistDigest("*", key, account_URL).verify(record.accountdigest) is False:
                        try:
                            alg = record.accountdigest.partition("/")[0]
                            d = PersistDigest._calc(alg, domain_name, key, account_URL)
                            g = PersistDigest._calc(alg, "*", key, account_URL)
                            logger.warning(
                                f"Domain _validation-persist. exist @ {name} with digest '{record.accountdigest}' (ours: '{d}')"
                            )
                            logger.warning(
                                f"Global _validation-persist. exist @ {name} with digest '{record.accountdigest}' (ours: '{g}')"
                            )
                        except Exception:
                            logger.exception("_calc failed")
                    else:
                        logger.info(f"Global _validation-persist. @ {name} is valid.)")
                        break
                else:
                    # matching domain record
                    logger.info(f"Domain _validation-persist. @ {name} with domain name {domain_name} is valid.)")
                    break
            else:
                continue

            # record matches
            break
        else:
            return None

        return record
