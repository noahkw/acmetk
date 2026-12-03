import json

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


def test_hashed_uri():
    """
    c.f. https://datatracker.ietf.org/doc/html/draft-ietf-acme-dns-persist-03#hashed-uri-example
    """

    domain_name = "example.com"
    key = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    account_URL = "https://ca.example/acct/123"

    assert PersistDigest(domain_name, key, account_URL).verify("sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw")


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
