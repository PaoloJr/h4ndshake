#!/usr/bin/env python3
"""AES-GCM authenticated encryption module for h4ndshake.

Provides AEAD (Authenticated Encryption with Associated Data) encryption and decryption using a 256-bit key and a 96-bit nonce, guaranteeing both confidentiality and integrity. <br>

main concepts/classes used from pyca/cryptography: <br>
[AESGCM](https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM) <br>
[NIST nonce-size recommendation](https://csrc.nist.gov/pubs/sp/800/38/d/final) for AES-GCM
"""

import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_data(
	plaintext: bytes,
	key: bytes | None = None,
	associated_data: bytes | None = None,
) -> tuple[bytes, bytes, bytes, int, int]:
	"""Encrypt plaintext using AES-GCM with 256-bit key and 96-bit nonce

	Args: <br>
	    &nbsp; plaintext: raw bytes to encrypt <br>
	    &nbsp; key: optional 256-bit (32-byte) symmetric key. If None, generates a fresh random key. <br>
	    &nbsp; associated_data: optional additional authenticated data bound to the GCM tag (`h4ndshake.MIN_AAD_LEN` string provided by sender).

	Returns: <br>
	    &nbsp; tuple: a 5-element tuple containing: <br>
	    &nbsp;&nbsp; key (bytes): 256-bit symmetric key. <br>
	    &nbsp;&nbsp; nonce (bytes): 96-bit cryptographic nonce <br>
	    &nbsp;&nbsp; ciphtertext (bytes): Cyphertext bytes with 16-byte authentication tag appended <br>
	    &nbsp;&nbsp; plain_len (int): Input plaintext byte length <br>
	    &nbsp;&nbsp; cipher_len (int): Output ciphertext byte length (including 16-byte authentication tag)
	"""
	if key is None:
		key = AESGCM.generate_key(bit_length=256)  # 32 bytes
	nonce = os.urandom(12)  # NIST recommended 96-bit nonce for AES-GCM
	aesgcm = AESGCM(key)
	ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=associated_data)
	return key, nonce, ciphertext, len(plaintext), len(ciphertext)


def decrypt_data(
	ciphertext: bytes,
	key: bytes,
	nonce: bytes,
	associated_data: bytes | None = None,
) -> tuple[bytes, int, int]:
	"""Decrypt and verify AES-GCM ciphertext

	Args: <br>
	    &nbsp; ciphertext: Encrypted bytes with appended authentication tag <br>
	    &nbsp; key: 256-bit symmetric key <br>
	    &nbsp; nonce: 96-bit nonce used during encryption <br>
	    &nbsp; associated_data: optional additional authenticated data bound during encryption

	Returns: <br>
	    &nbsp; tuple: 3-element tuple containing: <br>
	    &nbsp;&nbsp; plaintext (bytes): Decrypted plaintext bytes <br>
	    &nbsp;&nbsp; tag_bytes (int): Authentication tag byte length <br>
	    &nbsp;&nbsp; plain_len (int): Output plaintext byte length

	Raises: <br>
	    &nbsp; cyptography.exceptions.InvalidTag: If the authentication tag doesn’t validate this exception will be raised. This will occur when the ciphertext has been changed, but will also occur when the key, nonce, or associated data are wrong.
	"""
	aesgcm = AESGCM(key)
	plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=associated_data)
	tag_bytes = len(ciphertext) - len(plaintext)
	return plaintext, tag_bytes, len(plaintext)


if __name__ == "__main__":
	if len(sys.argv) < 2 or not sys.argv[1]:
		sys.exit("Error: Please provide text to encrypt. Usage: python aes.py 'your message'")

	plaintext = sys.argv[1].encode("utf-8")
	key, nonce, ciphertext, p_len, c_len = encrypt_data(plaintext)

	print(f"Key (hex):        {key.hex()}")
	print(f"Nonce (hex):      {nonce.hex()}")
	print(f"Ciphertext (hex): {ciphertext.hex()}")
	print(f"Plaintext length: {p_len} bytes")
	print(f"Ciphertext length: {c_len} bytes (includes appended 16-byte GCM tag)")

	try:
		decrypted, tag_len, dec_len = decrypt_data(ciphertext, key, nonce)
		print(f"Decrypted text:   {decrypted.decode('utf-8')}")
		print(f"Auth Tag Verified: {tag_len} bytes")
	except Exception as e:
		print(f"Decryption failed: {e}")
