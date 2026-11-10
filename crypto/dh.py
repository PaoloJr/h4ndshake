#!/usr/bin/env python3

# TODO: docs with pdoc
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# TODO:  return each variable to display in UI
def generate_keypair(
    parameters: dh.DHParameters | None = None,
) -> tuple[dh.DHPrivateKey, dh.DHPublicKey]:
    """Generate a fresh DHE keypair (creates 2048-bit parameters if none provided)."""
    if parameters is None:
        parameters = dh.generate_parameters(generator=2, key_size=2048)
    private_key = parameters.generate_private_key()
    return private_key, private_key.public_key()


def serialize_public_key(public_key: dh.DHPublicKey) -> bytes:
    """Serialize DH public key (and its p, g parameters) to PEM bytes for sockets."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(pem_bytes: bytes) -> dh.DHPublicKey:
    """Load peer's DH public key from PEM bytes received over a socket."""
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, dh.DHPublicKey):
        raise TypeError("PEM bytes do not represent a DH public key.")
    return key


def derive_shared_key(
    private_key: dh.DHPrivateKey, peer_public_key: dh.DHPublicKey
) -> bytes:
    """Perform DHE exchange and derive a 32-byte key via HKDF-SHA256."""
    shared_key = private_key.exchange(peer_public_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"handshake data",
    ).derive(shared_key)
