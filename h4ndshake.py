#!/usr/bin/env python3
"""Interactive Rich CLI frontend for h4ndshake."""

import argparse
import asyncio
import sys
from pathlib import Path

from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

import network
from crypto import aes, dh, rsa

console = Console()


def show_welcome() -> None:
    """Display the ASCII art banner and welcome instructions."""
    file_path = Path("./assets/ascii.txt")
    if file_path.exists():
        ascii_art = file_path.read_text(encoding="utf-8")
        console.print(Align.center(f"[bold cyan]{ascii_art}[/]"))

    welcome_text = (
        "[bold]Welcome to h4ndshake[/]\n\n"
        "Enter [bold cyan]s[/] to enter SEND mode (encrypt & transmit)\n"
        "Enter [bold cyan]r[/] to enter RECEIVE mode (setup RSA & DHE, listen & decrypt)\n"
        "Enter [bold cyan]q[/] to quit"
    )
    console.print(
        Align.center(Panel(welcome_text, border_style="cyan", padding=(1, 4)))
    )


async def run_receiver_cli(port: int) -> None:
    """Interactive Receiver flow: generate keys, listen, and decrypt."""
    with console.status(
        "[bold cyan]Generating ephemeral RSA-3072 & DHE-2048 keypairs in memory...[/]",
        spinner="dots",
    ):
        (
            rsa_priv,
            rsa_pub,
            rsa_fp,
            rsa_fp_hash,
            rsa_exponent,
            rsa_modulus,
            rsa_key_size,
            rsa_p_masked,
            rsa_q_masked,
            rsa_d_masked,
        ) = await asyncio.to_thread(rsa.generate_keypair)

        (
            dh_priv,
            dh_pub,
            dh_x_masked,
            dh_bits,
            dh_p,
            dh_g,
            dh_y,
        ) = await asyncio.to_thread(dh.generate_keypair)

    console.print(
        Panel(
            f"[bold]RSA Public-Key Fingerprint:[/]  {rsa_fp} ({rsa_fp_hash})\n"
            f"[bold]RSA Public Exponent 'e':[/]     {rsa_exponent}\n"
            f"[bold]RSA Public Modulus n (hex):[/]  0x{hex(rsa_modulus)[2:10]}... ({rsa_modulus.bit_length()} bits)\n"
            f"[bold]RSA Private key size:[/]        {rsa_key_size} bits\n"
            f"[bold]RSA Private 'p':[/]             {rsa_p_masked}\n"
            f"[bold]RSA Private 'q':[/]             {rsa_q_masked}\n"
            f"[bold]RSA Private 'd':[/]             {rsa_d_masked}\n"
            f"[bold]DHE Public Generator 'g':[/]    {dh_g} (p = {dh_p.bit_length()} bits)\n"
            f"[bold]DHE Private Exponent 'x':[/]    {dh_x_masked}",
            title="In-Memory Cryptographic Primitives Ready",
            border_style="cyan",
        )
    )

    with console.status(
        f"[bold yellow]Listening on TCP port {port} for incoming connection...[/]",
        spinner="point",
    ):
        key, nonce, ciphertext = await network.receive_payload_from_peer(port=port)

    console.print(
        Panel(
            f"[bold]Received payload:[/] {len(ciphertext)} bytes\n"
            f"[bold]AES Key (hex):[/]    {key.hex()}\n"
            f"[bold]AES Nonce (hex):[/]  {nonce.hex()}",
            title="TCP Socket Payload Received",
            border_style="yellow",
        )
    )

    if Prompt.ask("Decrypt payload now?", choices=["y", "n"], default="y") == "y":
        plaintext, tag_len, plain_len = aes.decrypt_data(ciphertext, key, nonce)
        console.print(
            Panel(
                plaintext.decode("utf-8", errors="replace"),
                title=f"Decrypted & Authenticated ({plain_len} bytes) | AES-GCM Tag Verified ({tag_len} bytes)",
                border_style="green",
            )
        )


async def run_sender_cli(host: str, port: int) -> None:
    """Interactive Sender flow: input text/file, encrypt with AES-GCM, and send."""
    mode = Prompt.ask(
        "Send [bold]t[/]ext or [bold]f[/]ile?", choices=["t", "f"], default="t"
    )
    if mode == "t":
        msg = Prompt.ask("Enter message to encrypt")
        data = msg.encode("utf-8")
        mode_info = "In-Memory Text"
    else:
        filepath = Path(Prompt.ask("Enter file path")).expanduser()
        if not filepath.is_file():
            console.print(f"[bold red]Error: File '{filepath}' not found.[/]")
            return
        data = filepath.read_bytes()
        mode_info = f"File: {filepath.name}"

    key, nonce, ciphertext, p_len, c_len = aes.encrypt_data(data)

    if mode == "f":
        enc_path = Path(f"{filepath.name}.enc")
        enc_path.write_bytes(ciphertext)
        mode_info = f"Saved encrypted file: {enc_path.name}"

    console.print(
        Panel(
            f"[bold]Mode:[/]             {mode_info}\n"
            f"[bold]Plaintext size:[/]   {p_len} bytes\n"
            f"[bold]Ciphertext size:[/]  {c_len} bytes (includes 16-byte auth tag)\n"
            f"[bold]Key (hex):[/]        {key.hex()}\n"
            f"[bold]Nonce (hex):[/]      {nonce.hex()}",
            title="Encrypted with AES-256-GCM",
            border_style="magenta",
        )
    )

    target = Prompt.ask("Enter Receiver IP/Host", default=host)
    if await network.send_payload_to_peer(
        key, nonce, ciphertext, host=target, port=port
    ):
        console.print(
            f"[bold green]:: Transmitted {c_len} bytes to Receiver ({target}:{port}) successfully![/]"
        )
    else:
        console.print(
            f"[bold red]!! Error: Connection refused at {target}:{port}. Ensure Receiver is listening.[/]"
        )


async def main() -> None:
    parser = argparse.ArgumentParser(description="h4ndshake P2P encrypted transfer")
    parser.add_argument(
        "role",
        nargs="?",
        choices=["s", "r", "send", "receive"],
        help="Mode to run ('s'/'send' or 'r'/'receive')",
    )
    parser.add_argument(
        "--host", default=network.TARGET_HOST, help="Receiver IP address"
    )
    parser.add_argument(
        "--port", type=int, default=network.DEFAULT_PORT, help="TCP port"
    )
    args = parser.parse_args()

    show_welcome()

    choice = args.role or Prompt.ask(
        "Select mode", choices=["s", "r", "q"], default="r"
    )
    if choice == "q":
        sys.exit(0)
    elif choice in ("r", "receive"):
        await run_receiver_cli(args.port)
    else:
        await run_sender_cli(args.host, args.port)


if __name__ == "__main__":
    asyncio.run(main())
