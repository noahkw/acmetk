import josepy.jwk
import pytest
from acme.challenges import DNS01
from acme.messages import ChallengeBody, Identifier, IdentifierType

from acmetk.plugins.rfc2136_solver import RFC2136Client


@pytest.mark.asyncio
async def test_rfc2136_client(rfc7517a2):
    """
    c.f. https://www.rfc-editor.org/info/rfc8555/#section-8.4
    """
    TOKEN = b"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
    DOMAIN = "www.example.org"
    assert josepy.b64encode(rfc7517a2.thumbprint()) == b"cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"

    client = RFC2136Client(
        RFC2136Client.Config(
            type="rfc2136",
            server="127.0.0.1",
            port=1153,
            keyid="update-key",
            alg="hmac-sha256",
            secret="Og34ItxlFZkJbsI1GYW6Aklo70tn3wuNIbKgKwXRGkw=",
            dns_servers=["127.0.0.1"],
        )
    )

    assert client._resolvers
    identifier = Identifier(typ=IdentifierType("dns"), value=DOMAIN)
    challenge = ChallengeBody(chall=DNS01(token=josepy.b64decode(TOKEN)))

    assert challenge.chall.validation_domain_name(identifier.value) == f"_acme-challenge.{DOMAIN}"
    assert challenge.chall.validation(rfc7517a2) == "1fCS1lh6WLuBWbvkmdEhdymEvTR8MuI63XqlRVleM9Q"

    await client.complete_challenge(rfc7517a2, identifier, challenge)
    await client.cleanup_challenge(rfc7517a2, identifier, challenge)
