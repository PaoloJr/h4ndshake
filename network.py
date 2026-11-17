#!/usr/bin/env python3
"""Asyncio TCP networking module for h4ndshake.

Handles asynchronous socket communication, local LAN server binding,
relay fallback, and secure transmission of RSA/DH public keys and AES-GCM payloads.
"""

import asyncio


async def handle_incoming_connection(reader, writer, on_message_received):
    """Server callback when a Sender connects to the Receiver listener."""
    try:
        # Read incoming data stream over TCP socket
        data = await reader.read(65536)
        if data and on_message_received:
            on_message_received(data)

        # Acknowledge receipt
        writer.write(b"ACK: Payload received securely.")
        await writer.drain()
    except Exception as e:
        print(f"[!] Network error during receive: {e}")
    finally:
        writer.close()
        await writer.wait_closed()


async def run_receiver_listener(
    host: str = "0.0.0.0", port: int = 54545, on_message_received=None
) -> None:
    """Start an asyncio TCP server to listen for incoming Sender transmissions.

    Args:
        host: Interface to bind to (default '0.0.0.0' for all interfaces). <br>
        port: TCP port to listen on (default 54545). <br>
        on_message_received: Callback function triggered when data arrives.
    """
    server = await asyncio.start_server(
        client_connected_cb=lambda r, w: handle_incoming_connection(
            r, w, on_message_received
        ),
        host=host,
        port=port,
    )
    addr = server.sockets[0].getsockname()
    print(f"[*] Receiver listening on {addr}...")

    async with server:
        await server.serve_forever()


async def send_payload_to_peer(host: str, port: int, payload: bytes) -> bool:
    """Connect to the Receiver (Local LAN first) and transmit encrypted payload.

    Args: <br>
        host: Target IP address or hostname. <br>
        port: Target TCP port. <br>
        payload: Serialized cryptographic payload to transmit.

    Returns: <br>
        bool: True if transmission succeeded, False otherwise.
    """
    try:
        reader, writer = await asyncio.open_connection(host=host, port=port)
        writer.write(payload)
        await writer.drain()

        response = await reader.read(1024)
        print(f"[+] Server response: {response.decode('utf-8', errors='replace')}")

        writer.close()
        await writer.wait_closed()
        return True
    except Exception as e:
        print(f"[!] Connection failed to {host}:{port} -> {e}")
        return False
