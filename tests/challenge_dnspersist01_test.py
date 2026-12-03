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
