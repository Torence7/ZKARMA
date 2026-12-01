"""Select the certified transport without exposing signing keys to the model."""
import os
from pathlib import Path
import sys

from .http import JsonHTTP
from .runtime import AgentError


def transport_from_env():
    """Return (transport, certified thumbprint), or (None, None) for dev mode."""
    key_path, cert_path = os.environ.get("ZKARMA_AGENT_KEY"), os.environ.get("ZKARMA_AGENT_CERT")
    if not key_path and not cert_path:
        return None, None
    if not key_path or not cert_path:
        raise AgentError("Set both ZKARMA_AGENT_KEY and ZKARMA_AGENT_CERT")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pki"))
    from integration.pki_adapters import AgentRequestSigner, SignedTransport, jwk_thumbprint
    from zkarma_pki import load_cert, load_private_key
    try:
        key, cert = load_private_key(key_path), load_cert(cert_path)
        if key.public_key().public_numbers() != cert.public_key().public_numbers():
            raise AgentError("Agent certificate does not match its private key")
    except (OSError, ValueError) as error:
        raise AgentError("Cannot load the configured agent key/certificate") from error
    return SignedTransport(AgentRequestSigner(key, cert), JsonHTTP(timeout=60)), jwk_thumbprint(cert.public_key())
