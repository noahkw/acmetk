import logging

import pytest
from yarl import URL

import acmetk.util
from acmetk import dnshelper
from acmetk.plugins.persist_solver import DNSPersistClient
from acmetk.server import AcmeCA
from acmetk.server.challenge_validator import DNSPERSIST01ChallengeValidator

from .clients import acmetkClient
from .services import CAService

log = logging.getLogger(__name__)
log.setLevel(logging.DEBUG)


@pytest.mark.asyncio(loop_scope="session")
async def test_ourclient_dnspersist(tmp_path_factory, unused_tcp_port_factory, db, rfc7517a, mocker):
    cipher, length = "RSA", 4096

    name = "acmetk"

    tmpdir = tmp_path_factory.mktemp("CA")

    verify = mocker.patch.object(dnshelper.PersistDigest, "verify", return_value=True)

    if True:
        service = CAService(tmpdir)
        await service.run(
            unused_tcp_port_factory(),
            db,
            AcmeCA.Config(
                db=db,
                challenge_validators=[
                    DNSPERSIST01ChallengeValidator.Config(
                        issuerDomainNames=["authority.example"], dns_servers=["127.0.0.1"], port=1153
                    )
                ],
            ),
        )
        #        await service.ca._db._recreate()
        directory: str = URL(next(iter(service.runner.sites)).name).with_path("directory")
    else:
        from .services import BrokerService

        service = BrokerService(tmpdir)

        await service.run(
            unused_tcp_port_factory(),
            db,
            AcmeCA.Config(
                db=db,
                challenge_validators=[
                    DNSPERSIST01ChallengeValidator.Config(
                        issuerDomainNames=["authority.example"], dns_servers=["127.0.0.1"], port=1153
                    )
                ],
            ),
        )
        directory: str = URL(next(iter(service.runner.sites)).name).with_path("broker/directory")

    tmpdir = tmp_path_factory.mktemp(name)

    client = acmetkClient((cipher, length), service, directory, tmpdir)
    from cryptography.hazmat.primitives import serialization

    (tmpdir / "account-key.pem").write_bytes(
        rfc7517a.key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    client.client = client._make_client(tmpdir / "account-key.pem", "acmetk@acmetk.example.org")

    client.client._challenge_solvers = {}
    client.client.register_challenge_solver(
        DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))
    )

    await client.register()
    #    print(client.client._account.kid)

    cert_key = client._make_key(client.tmpdir / "cert_key.pem", ("RSA", 4096))
    names = ["example.com"]
    csr = acmetk.util.generate_csr(names[0], cert_key, client.tmpdir / "csr.pem", names)

    await client.order(csr)


@pytest.mark.parametrize(
    "record,order,opt_out,policy,expect",
    [
        pytest.param("domain.example.com", "domain.example.com", False, None, True),
        pytest.param("domain.example.com", "a.domain.example.com", False, None, False),
        pytest.param("domain.example.com", "*.domain.example.com", False, None, False),
        pytest.param("wild.domain.example.com", "*.wild.domain.example.com", False, "wildcard", True),
        pytest.param("wild.domain.example.com", "a.wild.domain.example.com", False, "wildcard", True),
        pytest.param("global.example.com", "global.example.com", True, None, True),
        pytest.param("wild.global.example.com", "a.wild.global.example.com", True, "wildcard", True),
    ],
)
@pytest.mark.asyncio(loop_scope="session")
async def test_ourclient_dnspersist_nm(
    tmp_path_factory, unused_tcp_port_factory, db, rfc7517a, rfc2136cfg, record, order, opt_out, policy, expect
):
    cipher, length = "RSA", 4096

    name = "acmetk"

    tmpdir = tmp_path_factory.mktemp("CA")

    if True:
        service = CAService(tmpdir)
        await service.run(
            unused_tcp_port_factory(),
            db,
            AcmeCA.Config(
                db=db,
                allow_wildcard=True,
                challenge_validators=[
                    DNSPERSIST01ChallengeValidator.Config(
                        issuerDomainNames=["authority.example"], dns_servers=["127.0.0.1"], port=1153
                    )
                ],
            ),
        )
        #        await service.ca._db._recreate()
        directory: str = URL(next(iter(service.runner.sites)).name).with_path("directory")
    else:
        from .services import BrokerService

        service = BrokerService(tmpdir)

        await service.run(
            unused_tcp_port_factory(),
            db,
            AcmeCA.Config(
                db=db,
                challenge_validators=[
                    DNSPERSIST01ChallengeValidator.Config(
                        issuerDomainNames=["authority.example"], dns_servers=["127.0.0.1"], port=1153
                    )
                ],
            ),
        )
        directory: str = URL(next(iter(service.runner.sites)).name).with_path("broker/directory")

    tmpdir = tmp_path_factory.mktemp(name)

    client = acmetkClient((cipher, length), service, directory, tmpdir)
    from cryptography.hazmat.primitives import serialization

    (tmpdir / "account-key.pem").write_bytes(
        rfc7517a.key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    client.client = client._make_client(tmpdir / "account-key.pem", "acmetk@acmetk.example.org")

    client.client._challenge_solvers = {}
    client.client.register_challenge_solver(
        DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))
    )

    await client.register()

    from acmetk.dnshelper import PersistDigest, PersistRecord
    from acmetk.util import thumbprint

    pd = PersistDigest(record, thumbprint(rfc7517a), client.client._account.kid)
    v = PersistRecord(
        f"_validation-persist.{record}", "authority.example", pd.calc("sha-256", opt_out=opt_out), policy=policy
    )

    from acmetk.plugins.rfc2136_solver import RFC2136Client

    h: RFC2136Client = RFC2136Client(rfc2136cfg)
    await h.set_txt_record(v.name + ".", v.to_text())

    cert_key = client._make_key(client.tmpdir / "cert_key.pem", ("RSA", 4096))
    names = [order]
    csr = acmetk.util.generate_csr(names[0], cert_key, client.tmpdir / "csr.pem", names)

    if expect:
        await client.order(csr)
    else:
        from acmetk.client import CouldNotCompleteChallenge

        with pytest.raises((CouldNotCompleteChallenge, ValueError)):
            await client.order(csr)
    await h.delete_txt_record(v.name + ".", v.to_text())


@pytest.mark.parametrize(
    "addr,order,opt_out,policy,expect",
    [
        pytest.param("10.0.0.2", "10.0.0.2", False, None, True),
        pytest.param("10.0.0.3", "10.0.0.3", True, None, True),
        pytest.param("10.0.0.4", "10.0.0.5", False, None, False),
        pytest.param("10.0.0.6", "10.0.0.7", True, None, False),
    ],
)
@pytest.mark.asyncio(loop_scope="session")
async def test_ourclient_dnspersist_ip(
    tmp_path_factory, unused_tcp_port_factory, db, rfc7517a, rfc2136cfg, addr, order, opt_out, policy, expect
):
    cipher, length = "RSA", 4096

    name = "acmetk"

    tmpdir = tmp_path_factory.mktemp("CA")

    if True:
        service = CAService(tmpdir)
        await service.run(
            unused_tcp_port_factory(),
            db,
            AcmeCA.Config(
                db=db,
                allow_wildcard=True,
                challenge_validators=[
                    DNSPERSIST01ChallengeValidator.Config(
                        issuerDomainNames=["authority.example"], dns_servers=["127.0.0.1"], port=1153
                    )
                ],
            ),
        )
        #        await service.ca._db._recreate()
        directory: str = URL(next(iter(service.runner.sites)).name).with_path("directory")
    else:
        from .services import BrokerService

        service = BrokerService(tmpdir)

        await service.run(
            unused_tcp_port_factory(),
            db,
            AcmeCA.Config(
                db=db,
                challenge_validators=[
                    DNSPERSIST01ChallengeValidator.Config(
                        issuerDomainNames=["authority.example"], dns_servers=["127.0.0.1"], port=1153
                    )
                ],
            ),
        )
        directory: str = URL(next(iter(service.runner.sites)).name).with_path("broker/directory")

    import ipaddress

    record = ipaddress.ip_address(addr).reverse_pointer

    tmpdir = tmp_path_factory.mktemp(name)

    client = acmetkClient((cipher, length), service, directory, tmpdir)
    from cryptography.hazmat.primitives import serialization

    (tmpdir / "account-key.pem").write_bytes(
        rfc7517a.key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    client.client = client._make_client(tmpdir / "account-key.pem", "acmetk@acmetk.example.org")

    client.client._challenge_solvers = {}
    client.client.register_challenge_solver(
        DNSPersistClient(DNSPersistClient.Config(dns_servers=["127.0.0.1"], port=1153))
    )

    await client.register()

    from acmetk.dnshelper import PersistDigest, PersistRecord
    from acmetk.util import thumbprint

    pd = PersistDigest(record, thumbprint(rfc7517a), client.client._account.kid)
    v = PersistRecord(
        f"_ip-validation-persist.{record}", "authority.example", pd.calc("sha-256", opt_out=opt_out), policy=policy
    )

    from acmetk.plugins.rfc2136_solver import RFC2136Client

    h: RFC2136Client = RFC2136Client(rfc2136cfg)
    await h.set_txt_record(v.name + ".", v.to_text())

    cert_key = client._make_key(client.tmpdir / "cert_key.pem", ("RSA", 4096))
    names = [order]
    csr = acmetk.util.generate_csr(names[0], cert_key, client.tmpdir / "csr.pem", names)

    if expect:
        await client.order(csr)
    else:
        with pytest.raises(ValueError):
            await client.order(csr)
    await h.delete_txt_record(v.name + ".", v.to_text())
