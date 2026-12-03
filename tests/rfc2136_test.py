import pytest
from acme.challenges import DNS01
from acme.messages import ChallengeBody, Identifier, IdentifierType

from acmetk.plugins.rfc2136_solver import RFC2136Client


@pytest.mark.asyncio
async def test_rfc2136_client(rfc7517a):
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
    identifier = Identifier(typ=IdentifierType("dns"), value="test.example.com")
    challenge = ChallengeBody(chall=DNS01(token=b"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"))
    await client.complete_challenge(rfc7517a, identifier, challenge)
    await client.cleanup_challenge(rfc7517a, identifier, challenge)
