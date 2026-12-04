import json

import josepy
import pytest

from acmetk.dnshelper import PersistDigest, PersistRecord
from acmetk.models.messages import DNSPERSIST01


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
    c.f. https://datatracker.ietf.org/doc/html/draft-ietf-acme-dns-persist-03#hashed-uri-example
    """
    import josepy

    domain_name = "example.com"
    key = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    account_URL = "https://ca.example/acct/123"

    assert josepy.b64encode(rfc7517a.thumbprint()).decode() == key

    pd = PersistDigest(domain_name, key, account_URL)
    assert pd.verify("sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw")
    assert pd.verify("sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug", opt_out=True)


@pytest.mark.asyncio
async def test_resolve(tmp_path_factory, rfc7517a):
    import acme.messages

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
    assert await c.possible_challenge(identifier, challenge)
    assert await c.complete_challenge(c._client._private_key, identifier, challenge)


@pytest.mark.asyncio
async def test_policy_wildcard(tmp_path_factory, rfc7517a, rfc2136cfg):
    import acme.messages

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

    assert await c.possible_challenge(identifier, challenge) is False

    """13.4. Wildcard Validation Example"""
    from acmetk.plugins.rfc2136_solver import RFC2136Client

    h: RFC2136Client = RFC2136Client(rfc2136cfg)

    name = "_validation-persist.example.com"
    value = "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; policy=wildcard"

    v = PersistRecord(
        name,
        issuer_domain_name="authority.example",
        accountdigest=PersistDigest(
            "example.com", josepy.b64encode(key.thumbprint()).decode(), ac.client._account.kid
        ).calc("sha-256"),
        policy="wildcard",
    )

    assert PersistRecord.from_text(name, value) == v

    await h.set_txt_record(name + ".", value)

    assert await c.possible_challenge(identifier, challenge)
    assert await c.complete_challenge(c._client._private_key, identifier, challenge)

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

    assert bool(c._validate_dnspersist01_records(pd, ["authority.example"], wild, txtrecords)) is expect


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
            False,
            {
                "example.com": [
                    PersistRecord(
                        "a.example.com",
                        issuer_domain_name="authority.example",
                        accountdigest="sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
                    )
                ]
            },
            True,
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

    assert bool(c._validate_dnspersist01_records(pd, ["authority.example"], wild, txtrecords)) is expect
