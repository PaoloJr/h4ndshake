#!/usr/bin/env python3
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

if len(sys.argv) < 2 or not sys.argv[1]:
    sys.exit(
        "Error: Please provide text to encrypt. Usage: python rsa.py 'your message'"
    )

message = sys.argv[1].encode("utf-8")

# TODO: RSA-OAEP with 3072 bit key and SHA-256 limited to payload of 318 bytes!
private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
public_key = private_key.public_key()

ciphertext = public_key.encrypt(
    message,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    ),
)
print(f"Encrypted text: {ciphertext.hex()}")
print(f"Encrypted bytes length: {len(ciphertext)}")

decrypted_message = private_key.decrypt(
    ciphertext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    ),
)
print(f"Decrypted message: {decrypted_message.decode('utf-8')}")
