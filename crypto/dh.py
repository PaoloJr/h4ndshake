#!/usr/bin/env python3
"""Ephemeral Diffie-Hellman (EDH) key exchange module for h4ndshake.

Provides 2048-bit EDH parameter and keypair generation, PEM serialization, secure key-exchange and HKDF-SHA256 key derivation for both principals to execute.

main concepts/classes used from pyca/cryptography: <br>
[DHPublicKey class](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/dh/#cryptography.hazmat.primitives.asymmetric.dh.DHPublicKey) <br>
[DHPrivateKey class](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/dh/#cryptography.hazmat.primitives.asymmetric.dh.DHPrivateKey) <br>
[PEM encoding](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#pem) and [PublicFormat](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#cryptography.hazmat.primitives.serialization.PublicFormat)
"""

import warnings

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.utils import CryptographyDeprecationWarning

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)


def generate_parameters(key_size: int = 2048) -> dh.DHParameters:
    """Generate global DH parameters (prime p and generator g)

    Args: <br>
        &nbsp; key_size: Bit length of prime modulus 'p' (default = 2048)

    Returns: <br>
        &nbsp; dh.DHParameters: Reusable DH parameter object containing 'p' and 'g'
    """
    return dh.generate_parameters(generator=2, key_size=key_size)


def generate_keypair(
    parameters: dh.DHParameters | None = None,
) -> tuple[dh.DHPrivateKey, dh.DHPublicKey, str, int, int, int, int]:
    """Generate a fresh ephemeral EDH keypair and extract components for UI (masked private components).

    Args: <br>
        &nbsp; parameters: Optional pre-generated 'dh.DHParameters'. If 'None', generates fresh 2048 parameters.

    Returns: <br>
        &nbsp; tuple: 7-element tuple containing: <br>
        &nbsp;&nbsp; private_key: Ephemeral 'DHPrivateKey' object ($x$) <br>
        &nbsp;&nbsp; public_key: Ephemeral 'DHPublicKey' object ($y = g^x \bmod p$) <br>
        &nbsp;&nbsp; x_masked: Masked string representation of the private exponent ($x$) for UI display <br>
        &nbsp;&nbsp; x_bits: Bit length of the private exponent <br>
        &nbsp;&nbsp; p_int: Prime modulus $p$ as an integer <br>
        &nbsp;&nbsp; g_int: Generator $g$ as an integer <br>
        &nbsp;&nbsp; y_int: Ephemeral public value $y$ as an integer <br>
    """
    if parameters is None:
        parameters = generate_parameters(2048)

    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()

    public_numbers = public_key.public_numbers()
    p_int = public_numbers.parameter_numbers.p
    g_int = public_numbers.parameter_numbers.g
    y_int = public_numbers.y

    private_numbers = private_key.private_numbers()
    x_int = private_numbers.x
    x_bytes = x_int.to_bytes(length=(x_int.bit_length() + 7) // 8, byteorder="big")
    x_bits = x_int.bit_length()
    x_masked = f"0x{x_bytes[:2].hex()}...{x_bytes[-2:].hex()} [{x_bits}-bit private exponent x]"
    return private_key, public_key, x_masked, x_bits, p_int, g_int, y_int


def serialize_public_key(public_key: dh.DHPublicKey) -> bytes:
    """Serialize the ephemeral DH public key (including 'p' and 'g') to PEM bytes for socket transmission

    Args: <br>
        &nbsp; public_key: Unserialized ephemeral 'DHPublicKey' object

    Returns: <br>
        &nbsp; bytes: PEM-encoded 'SubjectPublicKeyInfo' format
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(pem_bytes: bytes) -> dh.DHPublicKey:
    """Deserialize a peer's ephemeral DH public key from PEM bytes received over a socket

    Args: <br>
        &nbsp; pem_bytes: PEM-encoded public key bytes received from network

    Returns: <br>
        &nbsp; dh.DHPublicKey: Deserialized peer ephemeral public key object

    Raises: <br>
        &nbsp; TypeError: If the PEM bytes do not represent a DH public key object <br>
        &nbsp; ValueError: if the PEM data's structure could not be decoded successfully <br>
        &nbsp; cryptography.exceptions.UnsupportedAlgorithm: if the serialized key type is not supported by the OpenSSL version 'cryptography' is using. <br>
    """
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, dh.DHPublicKey):
        raise TypeError("PEM bytes do not represent a DH public key object")
    return key


def derive_shared_key(
    private_key: dh.DHPrivateKey, peer_public_key: dh.DHPublicKey
) -> bytes:
    """Perform EDH exchange and derive a 256-bit shared session key via HKDF-SHA256

    Args: <br>
        &nbsp; private_key: Ephemeral 'DHPrivateKey' object <br>
        &nbsp; peer_public_key: Peer's ephemeral 'DHPublicKey' object loaded from socket

    Returns: <br>
        &nbsp; bytes: 256-bit (32-byte) shared session key
    """
    shared_secret = private_key.exchange(peer_public_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"h4ndshake-dhe-exchange",
    ).derive(shared_secret)
