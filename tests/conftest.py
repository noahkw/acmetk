import josepy.jwk
import pytest
import pytest_asyncio

from acmetk.server import AcmeCA
from acmetk.server.metrics import PrometheusMetricsMixin

from .services import BrokerService, CAService, ProxyService


def pytest_generate_tests(metafunc):
    if "client" in metafunc.fixturenames:
        options = []
        #        ak = [f"{c}{l}" for c, l in sum(map(lambda x: list(itertools.product((x[0],), x[1])), {"rsa": (2048, 4096), "ec": (256, 384, 521)}.items()),[])]
        ak = ["ec256"]
        #        ck = [f"{c}{l}" for c, l in sum(map(lambda x: list(itertools.product((x[0],), x[1])), {"rsa": (2048, 4096), "ec": (256, 384, 521)}.items()), [])]
        options += [f"acmetk::{a}" for a in ak]

        #        ak = [f"{c}{l}" for c, l in sum(map(lambda x: list(itertools.product((x[0],), x[1])), {"rsa": (2048, ), "ec": (256, 384)}.items()),[])]
        #        ck = [f"{c}{l}" for c, l in sum(map(lambda x: list(itertools.product((x[0],), x[1])), {"rsa": (2048, 4096), "ec": (256, 384)}.items()), [])]
        #        options += [f"certbot::{a}" for a in ak]

        options += ["certbot::rsa4096"]
        options += ["acmez::rsa4096"]
        options += ["acmesh::ec256"]
        options += ["acmetiny::rsa4096"]
        options += ["dehydrated::rsa4096"]

        metafunc.parametrize("client", options, ids=options, indirect=True)

    if "service" in metafunc.fixturenames:
        options = ["CA", "Broker::CA", "Proxy::CA"]
        metafunc.parametrize("service", options, ids=options, indirect=True)


@pytest.fixture(scope="session")
def service_config():
    return AcmeCA.Config(
        challenge_validators=[{"type": "dummy"}],
        db="postgresql://none/none",
        metrics=PrometheusMetricsMixin.Config(enable=True),
    )


@pytest_asyncio.fixture(loop_scope="session")
async def service(request, unused_tcp_port_factory, tmp_path_factory, db, service_config):
    tmpdir = tmp_path_factory.mktemp(request.param)
    if request.param == "CA":
        s = CAService(tmpdir)
    elif request.param == "Broker::CA":
        s = BrokerService(tmpdir)
    elif request.param == "Proxy::CA":
        s = ProxyService(tmpdir)
    else:
        raise ValueError(request.param)

    await s.run(unused_tcp_port_factory(), db, service_config)
    yield s
    await s.shutdown()
    await s.cleanup()


@pytest.fixture
def db():
    return "postgresql+asyncpg://acme-broker:acme-broker-debug-pw@localhost:55432/{database}"


@pytest.fixture
def rfc7517a() -> josepy.jwk.JWKRSA:
    key = josepy.jwk.JWKRSA.from_json(
        {
            # RFC 7638 itself only publishes the public key
            # RFC 7517, Appendix A
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "d": "X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqijwp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBznbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFzme1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q",
            "p": "83i-7IvMGXoMXCskv73TKr8637FiO7Z27zv8oj6pbWUQyLPQBQxtPVnwD20R-60eTDmD2ujnMt5PoqMrm8RfmNhVWDtjjMmCMjOpSXicFHj7XOuVIYQyqVWlWEh6dN36GVZYk93N8Bc9vY41xy8B9RzzOGVQzXvNEvn7O0nVbfs",
            "q": "3dfOR9cuYq-0S-mkFLzgItgMEfFzB2q3hWehMuG0oCuqnb3vobLyumqjVZQO1dIrdwgTnCdpYzBcOfW5r370AFXjiWft_NGEiovonizhKpo9VVS78TzFgxkIdrecRezsZ-1kYd_s1qDbxtkDEgfAITAG9LUnADun4vIcb6yelxk",
            "dp": "G4sPXkc6Ya9y8oJW9_ILj4xuppu0lzi_H7VTkS8xj5SdX3coE0oimYwxIi2emTAue0UOa5dpgFGyBJ4c8tQ2VF402XRugKDTP8akYhFo5tAA77Qe_NmtuYZc3C3m3I24G2GvR5sSDxUyAN2zq8Lfn9EUms6rY3Ob8YeiKkTiBj0",
            "dq": "s9lAH9fggBsoFR8Oac2R_E2gw282rT2kGOAhvIllETE1efrA6huUUvMfBcMpn8lqeW6vzznYY5SSQF7pMdC_agI3nG8Ibp1BUb0JUiraRNqUfLhcQb_d9GF4Dh7e74WbRsobRonujTYN1xCaP6TO61jvWrX-L18txXw494Q_cgk",
            "qi": "GyM_p6JrXySiz1toFgKbWV-JdI3jQ4ypu9rbMWx3rQJBfmt0FoYzgUIZEVFEcOqwemRN81zoDAaa-Bk0KWNGDjJHZDdDmFhW3AN7lI-puxk_mHZGJ11rxyR8O55XLSe3SPmRfKwZI6yU24ZxvQKFYItdldUKGzO6Ia6zTKhAVRU",
            "alg": "RS256",
            "kid": "2011-04-29",
        }
    )
    return key


@pytest.fixture
def rfc7517a2() -> josepy.jwk.JWKEC:
    key = josepy.jwk.JWKEC.from_json(
        {
            "kty": "EC",
            "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
            "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
        }
    )
    return key


@pytest.fixture
def rfc2136cfg():
    from acmetk.plugins.rfc2136_solver import RFC2136Client

    return RFC2136Client.Config(
        type="rfc2136",
        server="127.0.0.1",
        port=1153,
        keyid="update-key",
        alg="hmac-sha256",
        secret="Og34ItxlFZkJbsI1GYW6Aklo70tn3wuNIbKgKwXRGkw=",
        dns_servers=["127.0.0.1"],
    )
