#!/usr/bin/env python3
"""Interactive Rich CLI frontend for h4ndshake."""

import argparse
import asyncio
import glob
import os
import readline
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from rich.align import Align
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt

import network
from crypto import aes, dh, rsa

__all__ = ["MIN_AAD_LEN", "main", "receiver", "sender"]

console = Console()
MIN_AAD_LEN = 12
"""Minimum character length required when the Sender provides an optional passphrase (AAD)."""

readline.set_completer_delims(" \t\n;")
readline.parse_and_bind("tab: complete")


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
	console.print(Align.center(Panel(welcome_text, border_style="cyan", padding=(1, 4))))


def complete_path(text: str, state: int) -> str | None:
	"""Readline Tab-completion for filesystem paths."""
	expanded = os.path.expanduser(text)
	matches = [f"{m}/" if os.path.isdir(m) else m for m in glob.glob(f"{expanded}*")]
	return matches[state] if state < len(matches) else None


def prompt_filepath(prompt_text: str = "Enter file path", must_exist: bool = True, default_filename: str = "decrypted_payload.bin") -> Path:
	"""Prompt for a valid file path and a retry loop."""
	readline.set_completer(complete_path)
	try:
		while True:
			raw_path = Prompt.ask(prompt_text, default="" if must_exist else f"./{default_filename}").strip()
			if not raw_path:
				console.print("[bold red]Error: Please enter a file path.[/]")
				continue

			filepath = Path(raw_path).expanduser()
			if must_exist:
				if filepath.is_dir():
					console.print(f"[bold yellow]'{filepath}' is a directory. Please specify a file.[/]")
				elif not filepath.is_file():
					console.print(f"[bold red]Error: File '{filepath}' not found. Please try again.[/]")
				else:
					return filepath
			else:
				if filepath.is_dir():
					filepath = filepath / default_filename
				if not filepath.parent.exists():
					console.print(f"[bold red]Error: Parent directory '{filepath.parent}' does not exist.[/]")
					continue
				return filepath
	finally:
		readline.set_completer(None)


def prompt_port(default_port: int = network.DEFAULT_PORT) -> int:
	"""Prompt for a valid TCP port (1024-65535) with a default fallback."""
	while True:
		raw = Prompt.ask("Enter TCP port", default=str(default_port)).strip()
		if raw.isdigit() and 1024 <= int(raw) <= 65535:
			return int(raw)
		console.print("[bold red]Error: Please enter a valid port between 1024 and 65535.[/]")


def prompt_aad(for_decrypt: bool = False) -> bytes | None:
	"""Prompt for an optional passphrase / associated data (min length enforced for sender)."""
	if for_decrypt:
		raw = Prompt.ask("Enter passphrase / AAD (press Enter if none)", default="", password=True)
		return raw.encode("utf-8") if raw else None

	while True:
		raw = Prompt.ask(f"Enter optional passphrase / AAD (min {MIN_AAD_LEN} chars, or Enter to skip)", default="", password=True)
		if not raw:
			return None
		if len(raw) >= MIN_AAD_LEN:
			return raw.encode("utf-8")
		console.print(f"[bold red]Error: Passphrase must be at least {MIN_AAD_LEN} characters (or press Enter to skip).[/]")


def format_aes_summary(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None, prefix: str = "") -> str:
	"""Format AES-256-GCM key, nonce, AAD status, ciphertext preview, and 16B tag for sender panels."""
	raw_ciphertext, gcm_tag = ciphertext[:-16], ciphertext[-16:]
	ciphertext_preview = f"{raw_ciphertext[:16].hex()}{'...' if len(raw_ciphertext) > 16 else ''}"
	aad_info = f"Bound ({len(aad)} bytes)" if aad else "None (standard AES-GCM)"
	return (
		f"{prefix}"
		f"[bold]Ciphertext size:[/]     {len(ciphertext)} bytes ({len(raw_ciphertext)}B payload + 16B auth tag)\n"
		f"[bold]Associated Data:[/]     {aad_info}\n"
		f"[bold]AES-256 Key (hex):[/]   {key.hex()}\n"
		f"[bold]AES Nonce (96-bit):[/]  {nonce.hex()}\n"
		f"[bold]Ciphertext (hex):[/]    {ciphertext_preview}\n"
		f"[bold]GCM Auth Tag (16B):[/]  {gcm_tag.hex()}"
	)


def format_wire_summary(sender_dh_pem: bytes, dh_nonce: bytes, dh_wrapped_key: bytes, aes_nonce: bytes, ciphertext: bytes) -> str:
	"""Format incoming encrypted wire frame summary on the Receiver before unwrapping."""
	raw_ciphertext, gcm_tag = ciphertext[:-16], ciphertext[-16:]
	ciphertext_preview = f"{raw_ciphertext[:16].hex()}{'...' if len(raw_ciphertext) > 16 else ''}"
	raw_wrapped, dh_tag = dh_wrapped_key[:-16], dh_wrapped_key[-16:]
	return (
		f"[bold]Sender DHE PubKey:[/]   {len(sender_dh_pem)} bytes (PEM)\n"
		f"[bold]DHE Nonce (96-bit):[/]  {dh_nonce.hex()}\n"
		f"[bold]DHE-Wrapped Key:[/]     {raw_wrapped[:16].hex()}... ({len(dh_wrapped_key)}B: {len(raw_wrapped)}B RSA + 16B tag)\n"
		f"[bold]DHE GCM Tag (16B):[/]   {dh_tag.hex()}\n"
		f"[bold]AES Nonce (96-bit):[/]  {aes_nonce.hex()}\n"
		f"[bold]Payload Ciphertext:[/]  {ciphertext_preview} ({len(ciphertext)}B: {len(raw_ciphertext)}B + 16B tag)\n"
		f"[bold]Payload GCM Tag:[/]     {gcm_tag.hex()}"
	)


async def receiver() -> None:
	"""Interactive Receiver flow: generate keys, listen, unwrap handshake, and decrypt."""
	with console.status("[bold cyan]Generating ephemeral RSA-3072 & DHE-3072 keypairs in memory...[/]", spinner="dots"):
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

	rsa_pub_pem = rsa.serialize_public_key(_rsa_pub)
	dh_pub_pem = dh.serialize_public_key(_dh_pub)

	console.print(
		Panel(
			f"[bold]RSA Public-Key Fingerprint:[/]  [bold green]{rsa_fp}[/] ({rsa_fp_hash})\n"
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
			with console.status(f"[bold yellow]Listening on TCP port {port} for incoming connection (Ctrl+C to quit)...[/]", spinner="point"):
				sender_dh_pem, dh_nonce, dh_wrapped_key, aes_nonce, ciphertext = await network.receive_payload_from_peer(rsa_pub_pem, dh_pub_pem, port=port)
		except OSError as err:
			reason = err.strerror or str(err)
			console.print(f"[bold red]!! Port {port} is unavailable ({reason})[/]")
			port = prompt_port(default_port=port + 1)
			continue

		console.print(
			Panel(
				format_wire_summary(sender_dh_pem, dh_nonce, dh_wrapped_key, aes_nonce, ciphertext),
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
				sender_dh_pub = dh.load_public_key(sender_dh_pem)
				sender_dh_y = sender_dh_pub.public_numbers().y
				dh_shared_key = dh.derive_shared_key(_dh_priv, sender_dh_pub)

				rsa_enc_key, dh_tag_len, rsa_cipher_len = aes.decrypt_data(dh_wrapped_key, dh_shared_key, dh_nonce)
				aes_key, _, aes_key_len = rsa.decrypt_data(_rsa_priv, rsa_enc_key)

				console.print(
					Panel(
						f"[bold]RSA Public-Key Fingerprint:[/]  [bold green]{rsa_fp}[/] ({rsa_fp_hash})\n"
						f"[bold]Sender DHE Public Key 'y':[/]   0x{hex(sender_dh_y)[2:10]}... ({sender_dh_y.bit_length()} bits)\n"
						f"[bold]Derived DHE Shared Key:[/]      {dh_shared_key.hex()}\n"
						f"[bold]DHE-GCM Tag Verified:[/]        {dh_tag_len} bytes ({rsa_cipher_len}B RSA ciphertext unwrapped)\n"
						f"[bold]Recovered AES-256 Key:[/]       {aes_key.hex()} ({aes_key_len} bytes)",
						title="Handshake Unwrapped (DHE-3072 -> RSA-3072 OAEP -> AES-256 Key)",
						border_style="cyan",
					)
				)

				while True:
					aad = prompt_aad(for_decrypt=True)
					try:
						plaintext, tag_len, plain_len = aes.decrypt_data(ciphertext, aes_key, aes_nonce, associated_data=aad)
						break
					except InvalidTag:
						console.print("[bold red]!! Authentication failed: AES-GCM tag mismatch (wrong passphrase/AAD or tampered payload).[/]")
						if Prompt.ask("Retry passphrase / AAD?", choices=["y", "n"], default="y") == "n":
							plaintext = None
							break

				if plaintext is not None:
					preview = escape(plaintext[:500].decode("utf-8", errors="replace"))
					if plain_len > 500:
						preview += f"\n[dim]...\\[truncated {plain_len - 500} bytes][/]"
					aad_label = f" | AAD Verified ({len(aad)}B)" if aad else ""
					console.print(
						Panel(
							preview,
							title=f"Decrypted & Authenticated ({plain_len} bytes) | AES-GCM Tag Verified ({tag_len} bytes){aad_label}",
							border_style="green",
						)
					)
					if Prompt.ask("Save decrypted payload to disk?", choices=["y", "n"], default="n") == "y":
						save_path = prompt_filepath(prompt_text="Save destination path", must_exist=False)
						save_path.write_bytes(plaintext)
						console.print(f"[bold green]:: Saved {plain_len} bytes to '{save_path}'[/]")
			except Exception as err:
				console.print(f"[bold red]!! Decryption failed: {err or type(err).__name__}[/]")

		if Prompt.ask("Continue listening?", choices=["y", "n"], default="y") == "n":
			exit_app()


async def sender() -> None:
	"""Interactive Sender flow: encrypt with AES-GCM, run RSA + DHE handshake, wrap key, and transmit."""
	target = network.DEFAULT_TARGET_HOST
	port = network.DEFAULT_PORT
	while True:
		mode = Prompt.ask("\nSend [bold]t[/]ext, [bold]f[/]ile or [bold]q[/]uit?", choices=["t", "f", "q"], default="t")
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

		aad = prompt_aad(for_decrypt=False)
		aes_key, aes_nonce, ciphertext, p_len, c_len = aes.encrypt_data(data, associated_data=aad)
		prefix = f"[bold]Mode:[/]                {mode_info}\n[bold]Plaintext size:[/]      {p_len} bytes\n"
		console.print(
			Panel(format_aes_summary(aes_key, aes_nonce, ciphertext, aad=aad, prefix=prefix), title="Encrypted with AES-256-GCM", border_style="magenta")
		)

		target = Prompt.ask("Enter Receiver IP/Host (or 'q' to quit)", default=target)
		if target.lower() == "q":
			exit_app()

		port = prompt_port(default_port=port)

		with console.status(f"[bold cyan]Connecting to {target}:{port} & fetching Receiver public keys...[/]", spinner="dots"):
			handshake = await network.start_handshake_with_peer(host=target, port=port)

		if handshake is None:
			console.print(f"[bold red]!! Error: Connection refused at {target}:{port}. Ensure Receiver is listening.[/]")
			continue

		rec_rsa_pem, rec_dh_pem, reader, writer = handshake
		try:
			rec_rsa_pub = rsa.load_public_key(rec_rsa_pem)
			rec_dh_pub = dh.load_public_key(rec_dh_pem)
			rec_rsa_fp, rec_rsa_fp_hash = rsa.get_public_key_fingerprint(rec_rsa_pub)
			rec_rsa_nums = rec_rsa_pub.public_numbers()
			rec_dh_y = rec_dh_pub.public_numbers().y

			(
				s_dh_priv,
				s_dh_pub,
				s_dh_x_masked,
				_s_dh_x_bits,
				s_dh_p,
				s_dh_g,
				s_dh_y,
			) = await asyncio.to_thread(dh.generate_keypair, rec_dh_pub.parameters())

			sender_dh_pem = dh.serialize_public_key(s_dh_pub)
			dh_shared_key = dh.derive_shared_key(s_dh_priv, rec_dh_pub)
		except Exception as err:
			await network.close_stream(writer)
			console.print(f"[bold red]!! Handshake error: {err or type(err).__name__}[/]")
			continue

		console.print(
			Panel(
				f"[bold]Receiver RSA Fingerprint:[/]     [bold green]{rec_rsa_fp}[/] ({rec_rsa_fp_hash})\n"
				f"[bold]Receiver RSA Modulus 'n':[/]     0x{hex(rec_rsa_nums.n)[2:10]}... ({rec_rsa_nums.n.bit_length()} bits)\n"
				f"[bold]DHE Shared Prime 'p':[/]         0x{hex(s_dh_p)[2:10]}... ({s_dh_p.bit_length()} bits)\n"
				f"[bold]DHE Generator 'g':[/]            {s_dh_g}\n"
				f"[bold]Receiver DHE Public 'y_R':[/]    0x{hex(rec_dh_y)[2:10]}... ({rec_dh_y.bit_length()} bits)\n"
				f"[bold]Sender DHE Public 'y_S':[/]      0x{hex(s_dh_y)[2:10]}... ({s_dh_y.bit_length()} bits)\n"
				f"[bold]Sender DHE Private 'x_S':[/]     {s_dh_x_masked}\n"
				f"[bold]Derived DHE Shared Key:[/]       {dh_shared_key.hex()}",
				title="Peer Public Keys & Ephemeral DH Key Exchange",
				border_style="cyan",
			)
		)

		if Prompt.ask(f"Confirm Receiver RSA Fingerprint [bold green]{rec_rsa_fp}[/] & transmit?", choices=["y", "n"], default="y") == "n":
			await network.close_stream(writer)
			console.print("[bold yellow]:: Transmission cancelled by Sender.[/]")
			continue

		rsa_enc_key, rsa_in_len, rsa_out_len, rsa_scheme, _ = rsa.encrypt_data(rec_rsa_pub, aes_key)
		_, dh_nonce, dh_wrapped_key, _, dh_wrap_len = aes.encrypt_data(rsa_enc_key, key=dh_shared_key)

		console.print(
			Panel(
				f"[bold]RSA Wrapping Scheme:[/]          {rsa_scheme}\n"
				f"[bold]RSA-Encrypted AES Key:[/]        {rsa_enc_key[:16].hex()}... ({rsa_in_len}B -> {rsa_out_len}B)\n"
				f"[bold]DHE Wrapping Nonce (96-bit):[/]  {dh_nonce.hex()}\n"
				f"[bold]DHE-Wrapped Key Ciphertext:[/]   {dh_wrapped_key[:16].hex()}... ({dh_wrap_len}B: {rsa_out_len}B + 16B tag)\n"
				f"[bold]DHE GCM Auth Tag (16B):[/]       {dh_wrapped_key[-16:].hex()}",
				title="Session Key Wrapping (RSA-3072 OAEP -> DHE AES-256-GCM)",
				border_style="magenta",
			)
		)

		with console.status(f"[bold magenta] Transmitting wrapped key & {c_len:,}B ciphertext to {target}:{port}...[/]", spinner="dots"):
			success = await network.send_payload_to_peer(reader, writer, sender_dh_pem, dh_nonce, dh_wrapped_key, aes_nonce, ciphertext)
		if success:
			console.print(f"[bold green]:: Transmitted {c_len:,} bytes to Receiver ({target}:{port}) successfully![/]")
		else:
			console.print(f"[bold red]!! Error: Transmission failed to {target}:{port}.[/]")


async def main() -> None:
	parser = argparse.ArgumentParser(description="h4ndshake - Mr. Robot's file-sharing application")
	parser.add_argument(
		"role",
		nargs="?",
		choices=["s", "r", "send", "receive"],
		help="Mode to run ('s'/'send' or 'r'/'receive')",
	)
	args = parser.parse_args()

	show_welcome()

	choice = args.role or Prompt.ask("Select mode", choices=["s", "r", "q"], default="r")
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
