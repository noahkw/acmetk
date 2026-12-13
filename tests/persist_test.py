import json
from datetime import UTC, datetime, timedelta

import acme.messages
import pytest

from acmetk.dnshelper import PersistDigest, PersistRecord
from acmetk.models import IdentifierType
from acmetk.models.messages import DNSPERSIST01
from acmetk.util import thumbprint


def test_record():
    # https://www.rfc-editor.org/rfc/rfc8659.html#section-4.2
    data = "ca1.example; accountdigest=sha-256/qGV7z_u4K-mcpnqe1n9rforNnuQWLcNZTidyrtOhWac; policy=wildcard"

    r = PersistRecord.from_text("example.com", data)
    assert r.issuer_domain_name == "ca1.example"
    assert r.accountdigest == "sha-256/qGV7z_u4K-mcpnqe1n9rforNnuQWLcNZTidyrtOhWac"
    assert r.policy == "wildcard"


def test_challenge():
    c = DNSPERSIST01.json_loads(
        json.dumps(
            {
                "type": (t := "dns-persist-01"),
                "url": (u := "https://ca.example/acme/chall/5678"),
                "status": (s := "pending"),
                "issuerDomainNames": (d := ("authority.example", "ca.example.net")),
            }
        )
    )
    assert c.typ == t
    assert c.url == u
    assert c.status == s
    assert c.issuer_domain_names == d


def test_hashed_uri(rfc7517a):
    """
    c.f. https://datatracker.ietf.org/doc/html/draft-ietf-acme-dns-persist#hashed-uri-example
    """

    domain_name = "example.com"
    key = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    account_URL = "https://ca.example/acct/123"

    assert thumbprint(rfc7517a) == key

    pd = PersistDigest(domain_name, key, account_URL)
    assert pd.verify("sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw")
    assert pd.verify("sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug", opt_out=True)


@pytest.mark.asyncio
async def test_resolve(tmp_path_factory, rfc7517a):

    from acmetk.models.messages import DNSPERSIST01, Account
    from acmetk.plugins.persist_solver import DNSPersistClient

    from .clients import acmetkClient

    tmpdir = tmp_path_factory.mktemp("persist")
    c = DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))
    ac = acmetkClient(("RSA", 2048), None, None, tmpdir)
    key = rfc7517a

    ac.client._account = Account(kid="https://ca.example/acct/123")
    ac.client._private_key = key
    c._client = ac.client

    identifier = acme.messages.Identifier(typ=acme.messages.IdentifierType("dns"), value="example.com")
    challenge = acme.messages.ChallengeBody(chall=DNSPERSIST01(issuer_domain_names=["authority.example"]))
    wildcard = False
    assert await c.possible_challenge(identifier, challenge, wildcard)
    assert await c.complete_challenge(c._client._private_key, identifier, challenge, wildcard)


@pytest.mark.asyncio
async def test_policy_wildcard(tmp_path_factory, rfc7517a, rfc2136cfg):

    from acmetk.models.messages import DNSPERSIST01, Account
    from acmetk.plugins.persist_solver import DNSPersistClient

    from .clients import acmetkClient

    tmpdir = tmp_path_factory.mktemp("persist")
    c = DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))
    ac = acmetkClient(("RSA", 2048), None, None, tmpdir)
    key = rfc7517a

    ac.client._account = Account(kid="https://ca.example/acct/123")
    ac.client._private_key = key
    c._client = ac.client

    identifier = acme.messages.Identifier(typ=acme.messages.IdentifierType("dns"), value="*.example.com")
    challenge = acme.messages.ChallengeBody(chall=DNSPERSIST01(issuer_domain_names=["authority.example"]))
    wildcard = True
    assert await c.possible_challenge(identifier, challenge, wildcard) is False

    """13.4. Wildcard Validation Example"""
    from acmetk.plugins.rfc2136_solver import RFC2136Client

    h: RFC2136Client = RFC2136Client(rfc2136cfg)

    name = "_validation-persist.example.com"
    value = "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; policy=wildcard"

    v = PersistRecord(
        name,
        issuer_domain_name="authority.example",
        accountdigest=PersistDigest("example.com", thumbprint(key), ac.client._account.kid).calc("sha-256"),
        policy="wildcard",
    )

    assert PersistRecord.from_text(name, value) == v

    await h.set_txt_record(name + ".", value)

    assert await c.possible_challenge(identifier, challenge, wildcard)
    assert await c.complete_challenge(c._client._private_key, identifier, challenge, wildcard)

    await h.delete_txt_record(name + ".", value)


@pytest.mark.parametrize(
    "pd,wild,txtrecords,expect",
    [
        pytest.param(
            pd := PersistDigest(
                "example.com", "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", "https://ca.example/acct/123"
            ),
            True,
            {
                "example.com": [
                    wild := PersistRecord(
                        "example.com",
                        issuer_domain_name="authority.example",
                        accountdigest="sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
                        policy="wildcard",
                    )
                ]
            },
            True,
            id="c:wild-r:wild",
        ),
        pytest.param(
            pd,
            True,
            {
                "example.com": [
                    normal := PersistRecord(
                        "example.com",
                        issuer_domain_name="authority.example",
                        accountdigest="sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
                    )
                ]
            },
            False,
            id="c:wild-r:normal",
        ),
        pytest.param(pd, False, {"example.com": [wild]}, True, id="c:normal-r:wild"),
        pytest.param(pd, False, {"example.com": [normal]}, True, id="c:normal-r:normal"),
    ],
)
@pytest.mark.asyncio
async def test_wildcards(pd, wild, txtrecords, expect):
    from acmetk.plugins.persist_solver import DNSPersistClient

    c = DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))

    assert (
        bool(
            c._validate_dnspersist01_records(
                IdentifierType.DNS, "example.com", pd, ["authority.example"], wild, txtrecords
            )
        )
        is expect
    )


@pytest.mark.parametrize(
    "pd,wild,txtrecords,expect",
    [
        pytest.param(
            pd := PersistDigest(
                "example.com", "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", "https://ca.example/acct/123"
            ),
            False,
            {
                "example.com": [
                    PersistRecord(
                        "example.com",
                        issuer_domain_name="authority.example",
                        accountdigest="sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
                    )
                ]
            },
            True,
            id="out-example.com",
        ),
        pytest.param(
            pd,
            True,
            {
                "a.example.com": [
                    PersistRecord(
                        "a.example.com",
                        issuer_domain_name="authority.example",
                        accountdigest="sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
                    )
                ]
            },
            False,
            id="out-a.example.com",
        ),
        pytest.param(
            pd,
            False,
            {
                "a.example.org": [
                    PersistRecord(
                        "a.example.org",
                        issuer_domain_name="authority.example",
                        accountdigest="sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
                    )
                ]
            },
            False,
            id="out-diff",
        ),
        pytest.param(
            pd,
            False,
            {
                "a.example.org": [
                    PersistRecord(
                        "a.example.org",
                        issuer_domain_name="authority.example",
                        accountdigest="sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
                        policy="wildcard",
                    )
                ]
            },
            False,
            id="out-diff-wild",
        ),
    ],
)
@pytest.mark.asyncio
async def test_opt_out(pd, wild, txtrecords, expect):
    from acmetk.plugins.persist_solver import DNSPersistClient

    c = DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))

    assert (
        bool(
            c._validate_dnspersist01_records(
                IdentifierType.DNS, "example.com", pd, ["authority.example"], wild, txtrecords
            )
        )
        is expect
    )


def test_ancestorDomain():
    from acmetk.models.messages import DNSPERSIST01Response

    cls = DNSPERSIST01Response

    v = DNSPERSIST01Response()
    assert v.ancestorDomain is None

    w = cls.from_json(cls.fields_from_json(v.to_partial_json()))
    assert w.ancestorDomain is None

    v = DNSPERSIST01Response(ancestorDomain="example.com")
    assert v.ancestorDomain == "example.com"

    w = cls.from_json(cls.fields_from_json(v.to_partial_json()))
    assert w.ancestorDomain == "example.com"


@pytest.mark.asyncio
async def test_persist_until():
    from acmetk.plugins.persist_solver import DNSPersistClient

    c = DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))
    acct_uri = "https" + "://ca.example/acct/123"
    pd = PersistDigest("example.com", "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", acct_uri)

    expired_ts = int((datetime.now(UTC) - timedelta(hours=1)).timestamp())
    valid_ts = int((datetime.now(UTC) + timedelta(hours=1)).timestamp())
    digest = "sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw"

    expired_rec = PersistRecord.from_text(
        "example.com",
        f"authority.example; accountdigest={digest}; persistUntil={expired_ts}",
    )
    valid_rec = PersistRecord.from_text(
        "example.com",
        f"authority.example; accountdigest={digest}; persistUntil={valid_ts}",
    )

    assert f"persistUntil={expired_ts}" in expired_rec.to_text()
    assert (
        c._validate_dnspersist01_records(
            IdentifierType.DNS,
            "example.com",
            pd,
            ["authority.example"],
            False,
            {"example.com": [expired_rec]},
        )
        is None
    )
    assert (
        c._validate_dnspersist01_records(
            IdentifierType.DNS,
            "example.com",
            pd,
            ["authority.example"],
            False,
            {"example.com": [valid_rec]},
        )
        == valid_rec
    )


@pytest.mark.parametrize(
    "value, expect",
    [
        ("1924992000", datetime(2031, 1, 1, tzinfo=UTC)),
        ("9223372036854775807", datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)),
        ("9223372036854775808", ValueError),
        ("²", ValueError),
    ],
)
def test_persist_until_bounds(value, expect):
    data = f"ca1.example; accountdigest=sha-256/x; persistUntil={value}"
    if expect is ValueError:
        with pytest.raises(ValueError):
            PersistRecord.from_text("example.com", data)
    else:
        assert PersistRecord.from_text("example.com", data).persistUntil == expect


@pytest.mark.parametrize(
    "params, ok",
    [
        ("AccountDigest=sha-256/x; POLICY=wildcard; PersistUntil=1924992000", True),
        ("accountdigest=sha-256/x; AccountDigest=sha-256/x", False),
        ("accountdigest=sha-256/x; AccountURI=https://ca.example/acct/1", False),
    ],
)
def test_parameter_names_case_insensitive(params, ok):
    data = f"ca1.example; {params}"
    if ok:
        r = PersistRecord.from_text("example.com", data)
        assert (r.accountdigest, r.policy, r.persistUntil) == (
            "sha-256/x",
            "wildcard",
            datetime(2031, 1, 1, tzinfo=UTC),
        )
    else:
        with pytest.raises(ValueError):
            PersistRecord.from_text("example.com", data)


@pytest.mark.parametrize(
    "policy, expect",
    [("WildCard", "wildcard"), ("subdomains", None)],
)
def test_policy_values(policy, expect):
    r = PersistRecord.from_text("example.com", f"ca1.example; accountdigest=sha-256/x; policy={policy}")
    assert r.policy == expect


def test_policy_unknown_duplicate():
    with pytest.raises(ValueError):
        PersistRecord.from_text("example.com", "ca1.example; accountdigest=sha-256/x; policy=foo; policy=wildcard")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["PENDING", "READY"])
async def test_order_invalid_after_authorization_expired(status):
    from acmetk.models import Authorization, AuthorizationStatus, Identifier, IdentifierType, Order, OrderStatus

    authz = Authorization(
        status=AuthorizationStatus.VALID, wildcard=False, expires=datetime.now(UTC) - timedelta(seconds=1)
    )
    identifier = Identifier(type=IdentifierType.DNS, value="example.com", authorization=authz)
    order = Order(status=OrderStatus[status], expires=datetime.now(UTC) + timedelta(days=1), identifiers=[identifier])
    assert await order.validate() == OrderStatus.INVALID
