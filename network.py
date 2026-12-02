#!/usr/bin/env python3
"""Asyncio TCP networking module for h4ndshake.

Handles asynchronous socket communication, local LAN server binding,
relay fallback, and secure transmission (packing/unpacking) of RSA/DH public keys and AES-GCM payloads.
"""

import asyncio
import struct

__all__ = [
	"receive_payload_from_peer",
	"send_payload_to_peer",
	"start_handshake_with_peer",
]

DEFAULT_LISTEN_HOST = "0.0.0.0"
DEFAULT_TARGET_HOST = "127.0.0.1"
DEFAULT_PORT = 54545

# Fixed sizes: 12B DH nonce + 400B DH-wrapped RSA-3072 key (384B + 16B GCM tag) + 12B AES nonce
DH_NONCE_LEN = 12
DH_WRAPPED_KEY_LEN = 400
AES_NONCE_LEN = 12
MIN_CIPHERTEXT_LEN = 16

# TODO: should also handle WAN with TCP/TURN relay


def pack_public_keys(rsa_pem: bytes, dh_pem: bytes) -> bytes:
	"""Pack Receiver's PEM-encoded RSA and DH public keys with 4-byte length prefixes."""
	return struct.pack("!II", len(rsa_pem), len(dh_pem)) + rsa_pem + dh_pem


def unpack_public_keys(data: bytes) -> tuple[bytes, bytes]:
	"""Unpack Receiver's (rsa_pem, dh_pem) from raw length-prefixed socket bytes."""
	if len(data) < 8:
		raise ValueError(f"Malformed public key header: expected >= 8 bytes, got {len(data)}.")
	rsa_len, dh_len = struct.unpack("!II", data[:8])
	if len(data) != 8 + rsa_len + dh_len:
		raise ValueError(f"Malformed public key frame: expected {8 + rsa_len + dh_len} bytes, got {len(data)}.")
	return data[8 : 8 + rsa_len], data[8 + rsa_len :]


def pack_payload(
	sender_dh_pem: bytes,
	dh_nonce: bytes,
	dh_wrapped_key: bytes,
	aes_nonce: bytes,
	ciphertext: bytes,
) -> bytes:
	"""Pack Sender's DH public key, DH-wrapped RSA(AES) key, nonces, and AES-GCM ciphertext into a single frame."""
	return struct.pack("!I", len(sender_dh_pem)) + sender_dh_pem + dh_nonce + dh_wrapped_key + aes_nonce + ciphertext


def _unpack_payload(data: bytes) -> tuple[bytes, bytes, bytes, bytes, bytes]:
	"""Unpack raw socket bytes into (sender_dh_pem, dh_nonce, dh_wrapped_key, aes_nonce, ciphertext)."""
	fixed_tail = DH_NONCE_LEN + DH_WRAPPED_KEY_LEN + AES_NONCE_LEN + MIN_CIPHERTEXT_LEN
	if len(data) < 4 + fixed_tail:
		raise ValueError(f"Malformed packet: expected >= {4 + fixed_tail} bytes, got {len(data)}.")
	(dh_len,) = struct.unpack("!I", data[:4])
	offset = 4 + dh_len
	if len(data) < offset + fixed_tail:
		raise ValueError(f"Malformed packet: truncated payload for {dh_len}-byte DH public key.")

	sender_dh_pem = data[4:offset]
	dh_nonce = data[offset : offset + DH_NONCE_LEN]
	offset += DH_NONCE_LEN
	dh_wrapped_key = data[offset : offset + DH_WRAPPED_KEY_LEN]
	offset += DH_WRAPPED_KEY_LEN
	aes_nonce = data[offset : offset + AES_NONCE_LEN]
	offset += AES_NONCE_LEN
	ciphertext = data[offset:]
	return sender_dh_pem, dh_nonce, dh_wrapped_key, aes_nonce, ciphertext


async def close_stream(writer: asyncio.StreamWriter) -> None:
	"""Close an asyncio StreamWriter cleanly."""
	try:
		writer.close()
		await writer.wait_closed()
	except Exception:
		pass


async def start_handshake_with_peer(
	host: str = DEFAULT_TARGET_HOST,
	port: int = DEFAULT_PORT,
) -> tuple[bytes, bytes, asyncio.StreamReader, asyncio.StreamWriter] | None:
	"""Connect to the Receiver's TCP socket and fetch its PEM-encoded RSA & DH public keys.

	Args: <br>
	    &nbsp; host: Target IP/hostname (defaults to `127.0.0.1`). <br>
	    &nbsp; port: Target TCP port (defaults to `54545`).

	Returns: <br>
	    &nbsp; tuple | None: `(rsa_pem, dh_pem, reader, writer)` on success, or `None` if connection failed.
	"""
	try:
		reader, writer = await asyncio.open_connection(host=host, port=port)
		header = await reader.readexactly(8)
		rsa_len, dh_len = struct.unpack("!II", header)
		body = await reader.readexactly(rsa_len + dh_len)
		rsa_pem, dh_pem = unpack_public_keys(header + body)
		return rsa_pem, dh_pem, reader, writer
	except Exception:
		return None


async def send_payload_to_peer(
	reader: asyncio.StreamReader,
	writer: asyncio.StreamWriter,
	sender_dh_pem: bytes,
	dh_nonce: bytes,
	dh_wrapped_key: bytes,
	aes_nonce: bytes,
	ciphertext: bytes,
) -> bool:
	"""Transmit the packed DHE public key, wrapped session key, and AES-GCM ciphertext over an open connection.

	Args: <br>
	    &nbsp; reader: Open StreamReader from `start_handshake_with_peer`. <br>
	    &nbsp; writer: Open StreamWriter from `start_handshake_with_peer`. <br>
	    &nbsp; sender_dh_pem: Sender's PEM-encoded ephemeral DH public key. <br>
	    &nbsp; dh_nonce: 12-byte nonce used for DHE AES-GCM key wrapping. <br>
	    &nbsp; dh_wrapped_key: 400-byte DHE AES-GCM encrypted RSA(AES key). <br>
	    &nbsp; aes_nonce: 12-byte AES-GCM payload nonce. <br>
	    &nbsp; ciphertext: Encrypted payload bytes with 16-byte auth tag.

	Returns: <br>
	    &nbsp; bool: True if transmission and ACK succeeded, False otherwise.
	"""
	payload = pack_payload(sender_dh_pem, dh_nonce, dh_wrapped_key, aes_nonce, ciphertext)
	try:
		writer.write(payload)
		await writer.drain()
		writer.write_eof()
		ack = await reader.read(1024)
		return ack == b"ACK"
	except Exception:
		return False
	finally:
		await close_stream(writer)


async def receive_payload_from_peer(
	rsa_pem: bytes,
	dh_pem: bytes,
	host: str = DEFAULT_LISTEN_HOST,
	port: int = DEFAULT_PORT,
) -> tuple[bytes, bytes, bytes, bytes, bytes]:
	"""Open a TCP socket, send Receiver's RSA & DH public keys, and return one unpacked Sender payload.

	Args: <br>
	    &nbsp; rsa_pem: Receiver's PEM-encoded RSA-3072 public key. <br>
	    &nbsp; dh_pem: Receiver's PEM-encoded DHE-3072 public key. <br>
	    &nbsp; host: Interface to bind to (default `0.0.0.0` = all network cards). <br>
	    &nbsp; port: TCP port to listen on (default `54545`).

	Returns: <br>
	    &nbsp; tuple: `(sender_dh_pem, dh_nonce, dh_wrapped_key, aes_nonce, ciphertext)` unpacked from the Sender.
	"""
	loop = asyncio.get_running_loop()
	received_future: asyncio.Future[tuple[bytes, bytes, bytes, bytes, bytes]] = loop.create_future()
	pub_keys_frame = pack_public_keys(rsa_pem, dh_pem)

	async def handle_one_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
		try:
			writer.write(pub_keys_frame)
			await writer.drain()

			data = await reader.read()  # read until Sender's EOF
			if not data or received_future.done():
				return

			unpacked = _unpack_payload(data)
			writer.write(b"ACK")
			await writer.drain()
			received_future.set_result(unpacked)
		except Exception:
			pass
		finally:
			await close_stream(writer)

	server = await asyncio.start_server(handle_one_client, host=host, port=port)
	async with server:
		return await received_future
