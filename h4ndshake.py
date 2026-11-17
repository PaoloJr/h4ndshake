#!/usr/bin/env python3
"""Interactive Rich CLI frontend for h4ndshake."""

import argparse
import asyncio
import glob
import os
import readline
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


def _complete_path(text: str, state: int) -> str | None:
    """Readline Tab-completion callback for filesystem paths."""
    expanded = os.path.expanduser(text)
    matches = [f"{m}/" if os.path.isdir(m) else m for m in glob.glob(f"{expanded}*")]
    return matches[state] if state < len(matches) else None


def prompt_filepath(
    prompt_text: str = "Enter file path (Tab to autocomplete)",
    must_exist: bool = True,
    default_filename: str = "decrypted_payload.bin",
) -> Path:
    """Prompt for a valid file path with Tab autocompletion and a retry loop."""
    readline.set_completer_delims(" \t\n;")
    readline.parse_and_bind("tab: complete")
    readline.set_completer(_complete_path)
    try:
        while True:
            raw_path = Prompt.ask(
                prompt_text,
                default="" if must_exist else f"./{default_filename}",
            ).strip()
            if not raw_path:
                console.print("[bold red]Error: Please enter a file path.[/]")
                continue

            filepath = Path(raw_path).expanduser()
            if must_exist:
                if filepath.is_dir():
                    console.print(
                        f"[bold yellow]'{filepath}' is a directory. Please specify a file.[/]"
                    )
                elif not filepath.is_file():
                    console.print(
                        f"[bold red]Error: File '{filepath}' not found. Please try again.[/]"
                    )
                else:
                    return filepath
            else:
                if filepath.is_dir():
                    filepath = filepath / default_filename
                if not filepath.parent.exists():
                    console.print(
                        f"[bold red]Error: Parent directory '{filepath.parent}' does not exist.[/]"
                    )
                    continue
                return filepath
    finally:
        readline.set_completer(None)


async def receiver(port: int) -> None:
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
            f"[bold]DHE Prime Modulus 'p':[/]       0x{hex(dh_p)[2:10]}... ({dh_p.bit_length()} bits)\n"
            f"[bold]DHE Public Generator 'g':[/]    {dh_g}\n"
            f"[bold]DHE Public Key 'y' (g^x):[/]    0x{hex(dh_y)[2:10]}... ({dh_y.bit_length()} bits)\n"
            f"[bold]DHE Private Exponent 'x':[/]    {dh_x_masked}",
            title="In-Memory Cryptographic Primitives Ready",
            border_style="cyan",
        )
    )

    while True:
        with console.status(
            f"[bold yellow]Listening on TCP port {port} for incoming connection (Ctrl+C to quit)...[/]",
            spinner="point",
        ):
            key, nonce, ciphertext = await network.receive_payload_from_peer(port=port)

        raw_ct, gcm_tag = ciphertext[:-16], ciphertext[-16:]
        console.print(
            Panel(
                f"[bold]Total Frame Size:[/]    {len(ciphertext)} bytes ({len(raw_ct)}B ciphertext + 16B tag)\n"
                f"[bold]AES-256 Key (hex):[/]   {key.hex()}\n"
                f"[bold]AES Nonce (96-bit):[/]  {nonce.hex()}\n"
                f"[bold]Ciphertext (hex):[/]    {raw_ct[:16].hex()}{'...' if len(raw_ct) > 16 else ''}\n"
                f"[bold]GCM Auth Tag (16B):[/]  {gcm_tag.hex()}",
                title="TCP Socket Payload Received",
                border_style="yellow",
            )
        )

        action = Prompt.ask(
            "Action ([bold]y[/]=decrypt, [bold]n[/]=skip, [bold]q[/]=quit)",
            choices=["y", "n", "q"],
            default="y",
        )
        if action == "q":
            break
        if action == "y":
            try:
                plaintext, tag_len, plain_len = aes.decrypt_data(ciphertext, key, nonce)
                console.print(
                    Panel(
                        plaintext.decode("utf-8", errors="replace"),
                        title=f"Decrypted & Authenticated ({plain_len} bytes) | AES-GCM Tag Verified ({tag_len} bytes)",
                        border_style="green",
                    )
                )
                if (
                    Prompt.ask(
                        "Save decrypted payload to disk?",
                        choices=["y", "n"],
                        default="n",
                    )
                    == "y"
                ):
                    save_path = prompt_filepath(
                        prompt_text="Save destination path (Tab to autocomplete)",
                        must_exist=False,
                    )
                    save_path.write_bytes(plaintext)
                    console.print(
                        f"[bold green]:: Saved {plain_len} bytes to '{save_path}'[/]"
                    )
            except Exception as err:
                console.print(f"[bold red]!! Decryption failed: {err}[/]")

        if Prompt.ask("Continue listening?", choices=["y", "q"], default="y") == "q":
            break


async def sender(host: str, port: int) -> None:
    """Interactive Sender flow: input text/file, encrypt with AES-GCM, and send."""
    target = host
    while True:
        mode = Prompt.ask(
            "\nSend [bold]t[/]ext, [bold]f[/]ile or [bold]q[/]uit?",
            choices=["t", "f", "q"],
            default="t",
        )
        if mode == "q":
            break

        if mode == "t":
            msg = Prompt.ask("Enter message to encrypt")
            if not msg:
                console.print("[bold red]Error: Message cannot be empty.[/]")
                continue
            data = msg.encode("utf-8")
            mode_info = "In-Memory Text"
        else:
            filepath = prompt_filepath()
            data = filepath.read_bytes()
            mode_info = f"File: {filepath}"

        key, nonce, ciphertext, p_len, c_len = aes.encrypt_data(data)
        raw_ct, gcm_tag = ciphertext[:-16], ciphertext[-16:]

        console.print(
            Panel(
                f"[bold]Mode:[/]                {mode_info}\n"
                f"[bold]Plaintext size:[/]      {p_len} bytes\n"
                f"[bold]Ciphertext size:[/]     {c_len} bytes ({len(raw_ct)}B payload + 16B auth tag)\n"
                f"[bold]AES-256 Key (hex):[/]   {key.hex()}\n"
                f"[bold]AES Nonce (96-bit):[/]  {nonce.hex()}\n"
                f"[bold]Ciphertext (hex):[/]    {raw_ct[:16].hex()}{'...' if len(raw_ct) > 16 else ''}\n"
                f"[bold]GCM Auth Tag (16B):[/]  {gcm_tag.hex()}",
                title="Encrypted with AES-256-GCM",
                border_style="magenta",
            )
        )

        target = Prompt.ask("Enter Receiver IP/Host (or 'q' to quit)", default=target)
        if target.lower() == "q":
            break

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
    parser = argparse.ArgumentParser(
        description="h4ndshake - Mr. Robot's file-sharing application"
    )
    parser.add_argument(
        "role",
        nargs="?",
        choices=["s", "r", "send", "receive"],
        help="Mode to run ('s'/'send' or 'r'/'receive')",
    )
    args = parser.parse_args()

    show_welcome()

    choice = args.role or Prompt.ask(
        "Select mode", choices=["s", "r", "q"], default="r"
    )
    if choice == "q":
        sys.exit(0)
    elif choice in ("r", "receive"):
        await receiver(args.port)
    else:
        await sender(args.host, args.port)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[bold cyan]:: Exiting h4ndshake. Goodbye![/]")
        sys.exit(0)
