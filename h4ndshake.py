#!/usr/bin/env python3
"""Interactive Rich CLI frontend for h4ndshake."""

import argparse
import asyncio
import sys
from pathlib import Path

from rich.align import Align
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt

import network
from crypto import aes, dh, rsa

console = Console()


def exit_app() -> None:
    console.print("\n[bold cyan]:: Exiting h4ndshake. Goodbye![/]")
    sys.exit(0)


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


def prompt_filepath(
    prompt_text: str = "Enter file path",
    must_exist: bool = True,
    default_filename: str = "decrypted_payload.bin",
) -> Path:
    """Prompt for a valid file path and a retry loop."""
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


def prompt_port(default_port: int = network.DEFAULT_PORT) -> int:
    """Prompt for a valid TCP port (1024-65535) with a default fallback."""
    while True:
        raw = Prompt.ask("Enter TCP port", default=str(default_port)).strip()
        if raw.isdigit() and 1024 <= int(raw) <= 65535:
            return int(raw)
        console.print(
            "[bold red]Error: Please enter a valid port between 1024 and 65535.[/]"
        )


def _format_aes_summary(
    key: bytes, nonce: bytes, ciphertext: bytes, prefix: str = ""
) -> str:
    """Format AES-256-GCM key, nonce, ciphertext preview, and 16B tag for sender and receiver panels."""
    raw_ciphertext, gcm_tag = ciphertext[:-16], ciphertext[-16:]
    ciphertext_preview = (
        f"{raw_ciphertext[:16].hex()}{'...' if len(raw_ciphertext) > 16 else ''}"
    )
    return (
        f"{prefix}"
        f"[bold]Ciphertext size:[/]     {len(ciphertext)} bytes ({len(raw_ciphertext)}B payload + 16B auth tag)\n"
        f"[bold]AES-256 Key (hex):[/]   {key.hex()}\n"
        f"[bold]AES Nonce (96-bit):[/]  {nonce.hex()}\n"
        f"[bold]Ciphertext (hex):[/]    {ciphertext_preview}\n"
        f"[bold]GCM Auth Tag (16B):[/]  {gcm_tag.hex()}"
    )


async def receiver() -> None:
    """Interactive Receiver flow: generate keys, listen, decrypt."""
    with console.status(
        "[bold cyan]Generating ephemeral RSA-3072 & DHE-2048 keypairs in memory...[/]",
        spinner="dots",
    ):
        (
            _rsa_priv,
            _rsa_pub,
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
            _dh_priv,
            _dh_pub,
            dh_x_masked,
            _dh_x_bits,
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

    port = network.DEFAULT_PORT
    while True:
        try:
            with console.status(
                f"[bold yellow]Listening on TCP port {port} for incoming connection (Ctrl+C to quit)...[/]",
                spinner="point",
            ):
                key, nonce, ciphertext = await network.receive_payload_from_peer(
                    port=port
                )
        except OSError as err:
            reason = err.strerror or str(err)
            console.print(f"[bold red]!! Port {port} is unavailable ({reason})[/]")
            port = prompt_port(default_port=port + 1)
            continue

        console.print(
            Panel(
                _format_aes_summary(key, nonce, ciphertext),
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
            exit_app()
        if action == "y":
            try:
                plaintext, tag_len, plain_len = aes.decrypt_data(ciphertext, key, nonce)
                preview = escape(plaintext[:500].decode("utf-8", errors="replace"))
                if plain_len > 500:
                    preview += f"\n[dim]...\\[truncated {plain_len - 500} bytes][/]"
                console.print(
                    Panel(
                        preview,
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
                        prompt_text="Save destination path",
                        must_exist=False,
                    )
                    save_path.write_bytes(plaintext)
                    console.print(
                        f"[bold green]:: Saved {plain_len} bytes to '{save_path}'[/]"
                    )
            except Exception as err:
                console.print(
                    f"[bold red]!! Decryption failed: {err or type(err).__name__}[/]"
                )

        if Prompt.ask("Continue listening?", choices=["y", "n"], default="y") == "n":
            exit_app()


async def sender() -> None:
    """Interactive Sender flow: input text/file, encrypt with AES-GCM, and send."""
    target = network.DEFAULT_TARGET_HOST
    port = network.DEFAULT_PORT
    while True:
        mode = Prompt.ask(
            "\nSend [bold]t[/]ext, [bold]f[/]ile or [bold]q[/]uit?",
            choices=["t", "f", "q"],
            default="t",
        )
        if mode == "q":
            exit_app()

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
        prefix = f"[bold]Mode:[/]                {mode_info}\n[bold]Plaintext size:[/]      {p_len} bytes\n"
        console.print(
            Panel(
                _format_aes_summary(key, nonce, ciphertext, prefix=prefix),
                title="Encrypted with AES-256-GCM",
                border_style="magenta",
            )
        )

        target = Prompt.ask("Enter Receiver IP/Host (or 'q' to quit)", default=target)
        if target.lower() == "q":
            exit_app()

        port = prompt_port(default_port=port)

        with console.status(
            f"[bold magenta] Transmitting {c_len:,} bytes to {target}:{port}...[/]",
            spinner="dots",
        ):
            success = await network.send_payload_to_peer(
                key, nonce, ciphertext, host=target, port=port
            )
        if success:
            console.print(
                f"[bold green]:: Transmitted {c_len:,} bytes to Receiver ({target}:{port}) successfully![/]"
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
        exit_app()
    elif choice in ("r", "receive"):
        await receiver()
    else:
        await sender()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        exit_app()
