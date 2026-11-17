#!/usr/bin/env python3
"""Asyncio TCP networking module for h4ndshake.

Handles asynchronous socket communication, local LAN server binding,
relay fallback, and secure transmission (packing/unpacking) of RSA/DH public keys and AES-GCM payloads.
"""

import asyncio

DEFAULT_LISTEN_HOST = "0.0.0.0"
DEFAULT_TARGET_HOST = "127.0.0.1"
DEFAULT_PORT = 54545


def pack_payload(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Pack 32-byte AES key, 12-byte nonce, and ciphertext into a single frame."""
    return key + nonce + ciphertext


def unpack_payload(data: bytes) -> tuple[bytes, bytes, bytes]:
    """Unpack raw socket bytes into (key, nonce, ciphertext)."""
    if len(data) < 44:
        raise ValueError(f"Malformed packet: expected >= 44 bytes, got {len(data)}.")
    return data[:32], data[32:44], data[44:]


async def receive_payload_from_peer(
    host: str = DEFAULT_LISTEN_HOST, port: int = DEFAULT_PORT
) -> tuple[bytes, bytes, bytes]:
    """Open a TCP socket, wait for one incoming Sender payload, and return it.

    Args: <br>
        &nbsp; host: Interface to bind to (default `0.0.0.0` = all network cards). <br>
        &nbsp; port: TCP port to listen on (default `54545`).

    Returns: <br>
        &nbsp; tuple: `(key, nonce, ciphertext)` unpacked from the Sender.
    """
    loop = asyncio.get_running_loop()
    received_future: asyncio.Future[bytes] = loop.create_future()

    async def _handle_one_client(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            data = await reader.read()  # read until EOF
            writer.write(b"ACK")
            await writer.drain()
            if data and not received_future.done():
                received_future.set_result(data)
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(_handle_one_client, host=host, port=port)
    async with server:
        raw_data = await received_future

    return unpack_payload(raw_data)


async def send_payload_to_peer(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    host: str = DEFAULT_TARGET_HOST,
    port: int = DEFAULT_PORT,
) -> bool:
    """Connect to the Receiver's TCP socket and send the packed payload.

    Args: <br>
        &nbsp; key: 32-byte AES-256 key. <br>
        &nbsp; nonce: 12-byte AES-GCM nonce. <br>
        &nbsp; ciphertext: Encrypted payload bytes with auth tag. <br>
        &nbsp; host: Target IP/hostname (defaults to `127.0.0.1`). <br>
        &nbsp; port: Target TCP port (defaults to `54545`).

    Returns: <br>
        &nbsp; bool: True if transmission succeeded, False otherwise.
    """
    payload = pack_payload(key, nonce, ciphertext)
    try:
        reader, writer = await asyncio.open_connection(host=host, port=port)
        writer.write(payload)
        await writer.drain()
        writer.write_eof()  # end of payload
        await reader.read(1024)

        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False
