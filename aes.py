#!/usr/bin/env python3
import os
import sys

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

if len(sys.argv) < 2 or not sys.argv[1]:
    sys.exit(
        "Error: Please provide text to encrypt. Usage: python aes.py 'your message'"
    )

plaintext = sys.argv[1].encode("utf-8")

key = os.urandom(32)
iv = os.urandom(16)

# pad plaintext to a multiple of AES block size (128 bits / 16 bytes)
padder = padding.PKCS7(algorithms.AES(key).block_size).padder()
padded_data = padder.update(plaintext) + padder.finalize()

cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
encryptor = cipher.encryptor()
ciphertext = encryptor.update(padded_data) + encryptor.finalize()

print(f"Ciphertext (hex): {ciphertext.hex()}")
print(f"Ciphertext length (bytes): {len(ciphertext.hex())}")
