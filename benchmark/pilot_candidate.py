"""The pilot's frozen candidate values, mirroring protocol section 2.1."""

from .frozen_candidate import FrozenCandidate

PILOT_CANDIDATE = FrozenCandidate(
    engine_commit="944f882daec28cff63864e5b1f977b3076a74d7c",
    engine_content_sha256=(
        "080a1224efae77e1cdd0ff89170273cd448c891c2113cdd8a1faa4a32b84ccaa"
    ),
    engine_file_count=1168,
    image_id=(
        "sha256:a7121711a8b54008ce9132aebda9a260868ecb1546fb4ce4b7581362ad7da037"
    ),
    signature_bundle_sha256=(
        "05eb708d1e62e741b44f6bd820e4001824c5ec1ad4024c1d71517140d6662b72"
    ),
    public_key_sha256=(
        "5b079758e24e3e8733320fced07afe2853da5696bcdd6dd82ade7d91e950490b"
    ),
    worker_protocol_evidence="aegis.frontend-worker/3.0.0",
    protocol_version="0.2.0-pilot",
)
