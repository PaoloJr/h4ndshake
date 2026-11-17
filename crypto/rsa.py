#!/usr/bin/env python3
"""RSA-3072 OAEP asymmetric encryption module for h4ndshake.

Handles ephemeral 3072-bit RSA keypair generation, SHA-256 public key
fingerprinting, PEM socket serialization, and RSA-OAEP (SHA-256) wrapping
of symmetric session keys.

main concepts/classes used from pyca/cryptography: <br>
[RSAPublicKey class](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/#cryptography.hazmat.primitives.asymmetric.rsa.RSAPublicKey) <br>
[RSAPrivateKey class](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/#cryptography.hazmat.primitives.asymmetric.rsa.RSAPrivateKey) <br>
[RSA-OAEP padding class](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/#cryptography.hazmat.primitives.asymmetric.padding.OAEP) <br>
[PEM encoding](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#pem) and [PublicFormat](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#cryptography.hazmat.primitives.serialization.PublicFormat)
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _mask_int(val: int, label: str) -> str:
    """Format a large integer as a masked hex string with its bit length for UI display."""
    raw = val.to_bytes(length=(val.bit_length() + 7) // 8, byteorder="big")
    return f"0x{raw[:2].hex()}...{raw[-2:].hex()} [{val.bit_length()}-bit {label}]"


def generate_keypair() -> tuple[
    rsa.RSAPrivateKey,
    rsa.RSAPublicKey,
    str,
    str,
    int,
    int,
    int,
    str,
    str,
    str,
]:
    """Generate an ephemeral 3072-bit RSA keypair, fingerprint, and mathematical components.

    Returns: <br>
        &nbsp;tuple: a 10-element tuple containing: <br>
            &nbsp;&nbsp; private_key (rsa.RSAPrivateKey): Ephemeral 3072-bit RSA private key. <br>
            &nbsp;&nbsp; public_key (rsa.RSAPublicKey): Ephemeral RSA public key (e, n). <br>
            &nbsp;&nbsp; fingerprint (str): 16-character hex SHA-256 public key fingerprint. <br>
            &nbsp;&nbsp; fp_hash_name (str): Hash algorithm used for fingerprint <br>
            &nbsp;&nbsp; e_int (int): Public key exponent e (65537). <br>
            &nbsp;&nbsp; n_int (int): Public modulus n (p * q). <br>
            &nbsp;&nbsp; k_size (int): Key bit-length (3072 bits). <br>
            &nbsp;&nbsp; p_masked (str): Masked prime factor p (~1536 bits). <br>
            &nbsp;&nbsp; q_masked (str): Masked prime factor q (~1536 bits). <br>
            &nbsp;&nbsp; d_masked (str): Masked private exponent d (~3072 bits).
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public_key = private_key.public_key()
    fingerprint, fp_hash_name = get_public_key_fingerprint(public_key)

    priv_nums = private_key.private_numbers()
    pub_nums = priv_nums.public_numbers

    p_masked = _mask_int(priv_nums.p, "prime p")
    q_masked = _mask_int(priv_nums.q, "prime q")
    d_masked = _mask_int(priv_nums.d, "private exponent d")

    return (
        private_key,
        public_key,
        fingerprint,
        fp_hash_name,
        pub_nums.e,
        pub_nums.n,
        private_key.key_size,
        p_masked,
        q_masked,
        d_masked,
    )


def get_public_key_fingerprint(public_key: rsa.RSAPublicKey) -> tuple[str, str]:
    """Compute a short SHA-256 fingerprint of an RSA public key.

    Args: <br>
        &nbsp; public_key: Unserialized RSAPublicKey object.

    Returns: <br>
        &nbsp; tuple: A 2-element tuple containing: <br>
            &nbsp;&nbsp; fingerprint (str): First 16 hex characters (64 bits) of the DER-encoded digest. <br>
            &nbsp;&nbsp; hash_name (str): Name of the hash algorithm used (e.g., 'SHA256').
    """
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    hash_algo = hashes.SHA256()
    digest = hashes.Hash(hash_algo)
    digest.update(pub_bytes)
    return digest.finalize().hex()[:16], hash_algo.name.upper()


def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    """Serialize an RSA public key to PEM bytes for network (socket) transmission.

    Args: <br>
       &nbsp; public_key: Unserialized RSAPublicKey object.

    Returns: <br>
        &nbsp; bytes: PEM-encoded SubjectPublicKeyInfo bytes.
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(pem_bytes: bytes) -> rsa.RSAPublicKey:
    """Deserialize an RSA public key from PEM bytes received over a socket.

    Args: <br>
        &nbsp; pem_bytes: PEM-encoded public key bytes.

    Returns: <br>
        &nbsp; rsa.RSAPublicKey: Deserialized RSA public key object.

    Raises: <br>
        &nbsp; TypeError: If the PEM bytes do not represent an RSA public key.
    """
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("PEM bytes do not represent an RSA public key.")
    return key


def encrypt_data(
    public_key: rsa.RSAPublicKey, data: bytes
) -> tuple[bytes, int, int, str, str]:
    """Encrypt up to 318 bytes using RSA-3072 OAEP with SHA-256.

    Args: <br>
       &nbsp; public_key: Unserialized RSAPublicKey (public exponent e and modulus n). <br>
       &nbsp; data: Plaintext bytes to encrypt (maximum 318 bytes, e.g. AES key + nonce).

    Returns: <br>
        &nbsp; tuple: 5-element tuple containing ciphertext, intput size, output size padding scheme and hash algorithm

    Raises: <br>
        &nbsp; ValueError: If `data` exceeds the 318-byte RSA-3072 OAEP payload limit.
    """
    if len(data) > 318:
        raise ValueError(f"RSA-3072 OAEP max payload is 318 bytes (got {len(data)}).")

    pad = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    ciphertext = public_key.encrypt(plaintext=data, padding=pad)
    hash_name = pad._algorithm.name
    scheme_name = f"RSA-OAEP (MGF1-{hash_name})"
    return ciphertext, len(data), len(ciphertext), scheme_name, hash_name


def decrypt_data(
    private_key: rsa.RSAPrivateKey, ciphertext: bytes
) -> tuple[bytes, int, int]:
    """Decrypt 384 raw RSA-3072 OAEP ciphertext bytes back into plaintext bytes.

    Args: <br>
        &nbsp; private_key: Unserialized RSAPrivateKey object. <br>
        &nbsp; ciphertext: 384-byte RSA-OAEP encrypted payload.

    Returns: <br>
        &nbsp; tuple: 3-element tuple containing plaintext bytes, input ciphertext size, and output plaintext size
    """
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return plaintext, len(ciphertext), len(plaintext)
