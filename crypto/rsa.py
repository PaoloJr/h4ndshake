#!/usr/bin/env python3

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def generate_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey, str]:
    """Generate an ephemeral 3072-bit RSA keypair and its 16-char hex fingerprint."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public_key = private_key.public_key()
    fingerprint = get_public_key_fingerprint(public_key)
    return private_key, public_key, fingerprint


def get_public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """Return a short 16-char SHA-256 fingerprint of the public key."""
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(pub_bytes)
    return digest.finalize().hex()[:16]


# TODO: RSA-OAEP with 3072 bit key and SHA-256 limited to payload of 318 bytes!
def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    """Convert public key to PEM bytes for sending over a socket."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(pem_bytes: bytes) -> rsa.RSAPublicKey:
    """Load an RSA public key from PEM bytes received over a socket."""
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("PEM bytes do not represent an RSA public key.")
    return key


def encrypt_data(public_key: rsa.RSAPublicKey, data: bytes) -> bytes:
    """Encrypt up to 318 bytes using RSA-3072 OAEP (SHA-256). Returns 384 bytes."""
    if len(data) > 318:
        raise ValueError(f"RSA-3072 OAEP max payload is 318 bytes (got {len(data)}).")
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decrypt_data(private_key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
    """Read in 384 raw RSA ciphertext bytes and return the decrypted bytes."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
