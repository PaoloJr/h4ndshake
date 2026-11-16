#!/usr/bin/env python3
"""AES-GCM authenticated encryption module for h4ndshake

Provides AEAD (Authenticated Encryption with Associated Data) encryption and decryption using a 256-bit key and a 96-bit nonce, guaranteeing both confidentiality and integrity. <br>
[NIST nonce-size recommendation](https://csrc.nist.gov/pubs/sp/800/38/d/final) for AES-GCM
"""

import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_data(plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    """Encrypt plaintext using AES-GCM with 256-bit key and 96-bit nonce

    Args: <br>
        &nbsp; plaintext: raw bytes to encrypt

    Returns: <br>
        &nbsp; tuple: a 3-element tuple containing:
        &nbsp;&nbsp; key (bytes): 256-bit symmetric key.
        &nbsp;&nbsp; nonce (bytes): 96-bit cryptographic nonce
        &nbsp;&nbsp; ciphtertext (bytes): Cyphertext bytes with 16-byte authentication tag appended
    """
    key = AESGCM.generate_key(bit_length=256)  # 32 bytes
    nonce = os.urandom(12)  # NIST recommended 96-bit nonce for AES-GCM
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return key, nonce, ciphertext


def decrypt_data(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    """Decrypt and verify AES-GCM ciphertext

    Args: <br>
        &nbsp; ciphertext: Encrypted bytes with appended authentication tag
        &nbsp; key: 256-bit symmetric key
        &nbsp; nonce: 96-bit nonce used during encryption

    Returns: <br>
        &nbsp; bytes: plaintext bytes

    Raises: <br>
        &nbsp; cyptography.exceptions.InvalidTag: If the authentication tag doesn’t validate this exception will be raised. This will occur when the ciphertext has been changed, but will also occur when the key, nonce, or associated data are wrong.
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)


if __name__ == "__main__":
    if len(sys.argv) < 2 or not sys.argv[1]:
        sys.exit(
            "Error: Please provide text to encrypt. Usage: python aes.py 'your message'"
        )

    plaintext = sys.argv[1].encode("utf-8")
    key, nonce, ciphertext = encrypt_data(plaintext)

    print(f"Key (hex):        {key.hex()}")
    print(f"Nonce (hex):      {nonce.hex()}")
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Ciphertext length (bytes): {len(ciphertext)}")

    try:
        decrypted = decrypt_data(ciphertext, key, nonce)
        print(f"Decrypted text:   {decrypted.decode('utf-8')}")
    except Exception as e:
        print(f"Decryption failed: {e}")
