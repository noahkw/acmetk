import asyncio
import collections
import contextlib
import dataclasses
import hashlib
import ipaddress
import typing
from datetime import UTC, datetime

import dns.asyncresolver
import dns.name
import dns.resolver
from dns.asyncresolver import Resolver
from pydantic import Field
from pydantic_settings import BaseSettings

from acmetk.models import IdentifierType
from acmetk.util import base64url, logger


@dataclasses.dataclass(frozen=True)
class PersistDigest:
    domain_name: str
    key: str
    account_URL: str

    @staticmethod
    def _calc(
        alg: typing.Literal["sha-256", "sha-384", "sha-512", "sha3-256", "sha3-384", "sha3-512"] | str,
        domain_name: str,
        key: str,
        account_URL: str,
    ) -> str:
        if "/" in alg:
            alg, _, _ = alg.partition("/")
        if alg not in frozenset(["sha-256", "sha-384", "sha-512", "sha3-256", "sha3-384", "sha3-512"]):
            raise ValueError(f"alg {alg} not supported")
        preimage = bytes([len(domain_name)]) + f"{domain_name}{key}{account_URL}".encode("ascii")
        h = hashlib.new(alg)
        h.update(preimage)
        hash = base64url.encode(h.digest()).decode()
        accountdigest = f"{alg}/{hash}"
        return accountdigest

    def calc(self, alg, domain_name: str | None = None, opt_out: bool = False):
        domain_name = (domain_name or self.domain_name) if not opt_out else "*"
        return self._calc(alg, domain_name, self.key, self.account_URL)

    def verify(self, sig: str, domain_name: str | None = None, opt_out: bool = False) -> bool:
        try:
            return self.calc(sig, domain_name=domain_name, opt_out=opt_out) == sig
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

    def __eq__(self, obj):
        if not isinstance(obj, PersistRecord):
            return False
        return (self.name, self.accountdigest, self.persistUntil, self.policy) == (
            obj.name,
            obj.accountdigest,
            obj.persistUntil,
            obj.policy,
        )

    @classmethod
    def from_text(cls, name: str, data: str) -> typing.Self:
        parameters: dict[str, str | datetime | None] = {}
        issuer_domain_name: str
        parameters_: list[str]

        # https://www.rfc-editor.org/rfc/rfc8659.html#section-4.2

        issuer_domain_name, *parameters_ = data.split(";")

        for p in parameters_:
            tag, eq, value = p.partition("=")
            if not all([tag, eq, value]):
                raise ValueError("malformed")

            t, v = tag.strip(), value.strip()
            # names are case-insensitive; map to the spelling used as keyword below
            t = {"persistuntil": "persistUntil"}.get(t.lower(), t.lower())

            if not all([t, v]):
                raise ValueError("malformed")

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
                        if not (v.isascii() and v.isdigit()) or int(v) > 2**63 - 1:
                            raise ValueError(f"persistUntil must be an integer timestamp, got {v!r}")
                        # datetime ends at 9999-12-31; later (valid) values mean "no practical expiry"
                        parameters[t] = datetime.fromtimestamp(min(int(v), 253402300799), tz=UTC)
                    case "policy":
                        # any other value counts as no policy (exact name only); stored to catch duplicates
                        parameters[t] = "wildcard" if v.lower() == "wildcard" else None

                    case "accounturi":
                        raise ValueError(f"{t} is invalid keyword")
                    case _:
                        pass
            except ValueError:  # noqa: TRY203
                raise
        if issuer_domain_name is None or "accountdigest" not in parameters or name is None:
            raise ValueError(f"missing values {issuer_domain_name=} {parameters}")
        return cls(name, issuer_domain_name.strip(), **parameters)

    def to_text(self):
        values = [self.issuer_domain_name]
        for k in ["accountdigest", "persistUntil", "policy"]:
            if (v := getattr(self, k, None)) is not None:
                if isinstance(v, datetime):
                    v = int(v.timestamp())
                values.append(f"{k}={v}")
        return ";".join(values)

    def __repr__(self) -> str:
        return f"<PersistRecord {self.name} {self.to_text()}>"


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

    async def query_dnspersist01_records(
        self,
        typ: IdentifierType,
        domain_name: str,
        wildcard: bool,
        key: str,
        account_URL: str,
        issuer_domain_names: list[str],
    ) -> PersistRecord | None:
        if typ == IdentifierType.DNS:
            name_: dns.name.Name = dns.name.from_text(domain_name)
            if name_.labels[0] == b"*":
                name_ = name_.parent()
                domain_name = name_.to_text(omit_final_dot=True)
            names = [dns.name.from_text("_validation-persist", origin=name_)]
            names.extend(
                [
                    dns.name.from_text("_validation-persist", origin=(name_ := name_.parent()))
                    for _ in range(len(name_.labels) - 3)
                ]
            )
        elif typ == IdentifierType.IP:
            domain_name = ipaddress.ip_address(domain_name).reverse_pointer
            name_: dns.name.Name = dns.name.from_text(domain_name)
            names = [dns.name.from_text("_ip-validation-persist", origin=name_)]
        else:
            raise ValueError(typ)

        records: list[dict[Resolver, TXTRecord]] = await self._query_dnspersist01_records(names)
        txtrecords: dict[str, list[PersistRecord]] = await self._process_dnspersist01_records(records)

        pd = PersistDigest(domain_name, key, account_URL)

        return self._validate_dnspersist01_records(typ, domain_name, pd, issuer_domain_names, wildcard, txtrecords)

    async def _query_dnspersist01_records(self, names: list[dns.name.Name]):
        tasks = []
        async with asyncio.TaskGroup() as tg:
            for name in names:
                task = tg.create_task(self._query_txt_records(name.to_text()))
                tasks.append(task)

        return [x.result() for x in tasks]

    async def _process_dnspersist01_records(
        self, records: list[dict[Resolver, TXTRecord]]
    ) -> dict[str, list[PersistRecord]]:
        txtrecords: dict[str, list[PersistRecord]] = collections.defaultdict(list)

        r: dict[Resolver, TXTRecord]
        for r in records:
            txtrecord: TXTRecord
            for txtrecord in r.values():
                if not txtrecord.values:
                    continue
                rs = []
                name = dns.name.from_text(txtrecord.name).parent().to_text(omit_final_dot=True)
                """drop _validation-persist."""

                for i in txtrecord.values:
                    try:
                        rs.append(PersistRecord.from_text(name, i))
                    except ValueError as e:
                        logger.warning(f"Ignore invalid dns-persists-01 record @{name}='{i}' ({e}).")
                        continue
                if rs:
                    txtrecords[name].extend(rs)

        return txtrecords

    def _validate_dnspersist01_records(
        self,
        typ: IdentifierType,
        domain_name: str,
        pd: PersistDigest,
        issuer_domain_names: list[str],
        wildcard: bool,
        txtrecords: dict[str, list[PersistRecord]],
    ):
        iname: str
        records: list[PersistRecord]
        record: PersistRecord
        for iname, records in sorted(txtrecords.items(), key=lambda x: len(x[0])):
            for record in records:
                assert record.name == iname
                if record.issuer_domain_name not in issuer_domain_names:
                    # other ca
                    logger.warning(f"_validation-persist.{record.name} for other authority {record.issuer_domain_name}")
                    continue

                if record.persistUntil is not None and record.persistUntil <= datetime.now(UTC):
                    logger.warning(f"_validation-persist.{record.name} expired at {record.persistUntil.isoformat()}")
                    continue

                if typ == IdentifierType.DNS:
                    if wildcard and record.policy != "wildcard":
                        # wildcard domain requires wildcard policy
                        logger.warning(f"_validation-persist.{record.name} not a wildcard ({wildcard=})")
                        continue

                    if record.name != domain_name or wildcard:
                        if record.policy != "wildcard":
                            # domain mismatch - no wildcard
                            logger.warning(f"_validation-persist.{record.name} not a wildcard")
                            continue
                        if not dns.name.from_text(record.name).is_superdomain(dns.name.from_text(domain_name)):
                            logger.warning(f"{record.name} is not a superdomain of {domain_name}")
                            continue

                if not pd.verify(record.accountdigest, domain_name=record.name):
                    if not pd.verify(record.accountdigest, domain_name=record.name, opt_out=True):
                        try:
                            alg = record.accountdigest.partition("/")[0]
                            d = pd.calc(alg, domain_name=record.name)
                            g = pd.calc(alg, domain_name=record.name, opt_out=True)
                            logger.warning(
                                f"Domain _validation-persist.{record.name} digest mismatch '{record.accountdigest}' (ours: '{d}')"
                            )
                            logger.warning(
                                f"Global _validation-persist.{record.name} digest mismatch '{record.accountdigest}' (ours: '{g}')"
                            )
                        except Exception:
                            logger.exception("_calc failed")
                    else:
                        logger.info(f"Global _validation-persist.{record.name} is valid. (opt_out)")
                        break
                else:
                    # matching domain record
                    logger.info(
                        f"Domain _validation-persist.{record.name} with domain name {pd.domain_name} is valid.)"
                    )
                    break
            else:
                continue

            # record matches
            break
        else:
            return None

        return record
