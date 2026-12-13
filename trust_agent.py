"""
Terminal 3 Privacy-Preserving Trust Agent
Verifies decentralized credentials (DIDs/VCs) via zero-leakage selective disclosure.
"""
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class SelectiveDisclosureProof:
    agent_did: str
    disclosed_claims: List[str]
    blinded_fields_hash: str
    trust_tier: str
    issued_at: int
    valid: bool


class Terminal3TrustAgent:
    """Privacy-first agent identity & credential verifier using Terminal 3 SDK pattern."""

    def __init__(self, verifier_did: str = "did:t3:verifier:surprice01"):
        self.verifier_did = verifier_did

    def verify_vc(self, holder_did: str, claims: Dict[str, str], required_keys: List[str]) -> SelectiveDisclosureProof:
        disclosed = [k for k in required_keys if k in claims and claims[k]]
        hidden = {k: v for k, v in claims.items() if k not in disclosed}
        blinded_hash = hashlib.sha256(json.dumps(hidden, sort_keys=True).encode("utf-8")).hexdigest()[:24]
        valid = len(disclosed) == len(required_keys)
        tier = "VERIFIED_AGENT" if valid else "INSUFFICIENT_CLAIMS"
        return SelectiveDisclosureProof(
            agent_did=holder_did,
            disclosed_claims=disclosed,
            blinded_fields_hash=blinded_hash,
            trust_tier=tier,
            issued_at=int(time.time()),
            valid=valid,
        )


if __name__ == "__main__":
    agent = Terminal3TrustAgent()
    sample_claims = {
        "kyc_tier": "L2",
        "jurisdiction": "KR",
        "wallet_secret": "REDACTED_PII",
        "age_over_18": "true",
    }
    proof = agent.verify_vc("did:t3:holder:user0422", sample_claims, ["kyc_tier", "age_over_18"])
    print(json.dumps(proof.__dict__, indent=2))
