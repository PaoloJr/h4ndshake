#!/usr/bin/env python3
import os
import sys

# TODO: docs with pdoc
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


# TODO: needs to be authenticated encryption (AEAD); key shared via other means
# options:
# AES-CBC with HMAC: requires padding (vuln: padding oracle attack), longer 256-bit tag, more complex (two distinct keys)
# AES-GCM: simpler setup (single primitive), shorter tag (128 bit), careful with reuse of key or IV!
# see: https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM
# on RNG, see: https://cryptography.io/en/3.4.2/random-numbers.html
# return each variable to display in UI
def encrypt_data(plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    key = os.urandom(32)
    iv = os.urandom(16)

    # pad plaintext to a multiple of AES block size (128 bits / 16 bytes)
    padder = padding.PKCS7(algorithms.AES(key).block_size).padder()
    padded_data = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return key, iv, ciphertext


def decrypt_data(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(algorithms.AES(key).block_size).unpadder()
    plaintext = unpadder.update(padded_data) + unpadder.finalize()

    return plaintext


if __name__ == "__main__":
    if len(sys.argv) < 2 or not sys.argv[1]:
        sys.exit(
            "Error: Please provide text to encrypt. Usage: python aes.py 'your message'"
        )

    plaintext = sys.argv[1].encode("utf-8")
    key, iv, ciphertext = encrypt_data(plaintext)

    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Ciphertext length (bytes): {len(ciphertext)}")
