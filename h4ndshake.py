#!/usr/bin/env python3
from pathlib import Path

# TODO: docs with pdoc on the primary functions of each screen
from textual import log
from textual.app import App, ComposeResult
from textual.screen import Screen
from textual.widgets import (
    DirectoryTree,
    Footer,
    Header,
    Input,
    Log,
    RadioButton,
    RadioSet,
    Static,
)

from crypto import aes, rsa


class HomeScreen(Screen):
    """Initial screen: user chooses Send or Receive role/mode"""

    BINDINGS = [
        ("s", "go_send", "send"),
        ("r", "go_receive", "receive"),
        ("q", "app.quit", "quit"),
    ]

    def compose(self) -> ComposeResult:
        yield Header()

        file_path = Path("./assets/ascii.txt")
        file_contents = (
            file_path.read_text(encoding="utf-8") if file_path.exists() else ""
        )
        yield Static(file_contents, id="ascii")
        yield Static(
            "Welcome to h4ndshake\n\n"
            "Press [b]s[/b] to enter SEND mode (encrypt & transmit)\n"
            "Press [b]r[/b] to enter RECEIVE mode (setup RSA, listen & decrypt)",
            id="welcome_box",
        )
        yield Footer()

    def action_go_send(self) -> None:
        self.app.push_screen("send")

    def action_go_receive(self) -> None:
        self.app.push_screen("receive")


class SendScreen(Screen):
    """Sender workflow with Send-specific keybindings."""

    BINDINGS = [
        ("e", "encrypt", "encrypt"),
        ("s", "send", "send"),
        ("c", "copy", "copy ciphertext"),
        ("escape", "unfocus_or_back", "unfocus/back"),
    ]

    def __init__(self):
        super().__init__()
        self.selected_file: Path | None = None
        self.is_file_mode: bool = False
        self.last_key: bytes | None = None
        self.last_iv: bytes | None = None
        self.last_ciphertext: bytes | None = None
        self.last_enc_path: Path | None = None
        self.last_result: str | None = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield RadioSet(
            RadioButton("Send Text", id="mode_text", value=True),
            RadioButton("Send File", id="mode_file"),
            id="input_mode",
        )
        yield Input(placeholder="Enter message to encrypt...", id="text_input")
        yield DirectoryTree("./", id="file_picker")
        yield Static("Select input and press 'e' to encrypt.", id="output")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#file_picker").display = False
        self.sub_title = "[SEND MODE]"

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        is_text_mode = event.pressed.id == "mode_text"
        text_input = self.query_one("#text_input", Input)
        file_picker = self.query_one("#file_picker", DirectoryTree)

        text_input.display = is_text_mode
        file_picker.display = not is_text_mode
        if not is_text_mode:
            file_picker.reload()
        (text_input if is_text_mode else file_picker).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.query_one("#input_mode", RadioSet).focus()
        self.query_one("#output", Static).update(
            f"Locked in ({len(event.value)} chars). Press 'e' to encrypt, then 's' to send."
        )

    def on_directory_tree_file_selected(
        self, event: DirectoryTree.FileSelected
    ) -> None:
        self.selected_file = event.path
        self.query_one("#output", Static).update(
            f"Selected file: {event.path.name} - Press 'e' to encrypt"
        )

    def get_input_bytes(self) -> bytes | None:
        """Read bytes from either the text input box or the selected file."""
        output = self.query_one("#output", Static)
        if self.query_one("#text_input").display:
            text = self.query_one("#text_input", Input).value
            if not text:
                output.update("Error: Please enter some text first.")
                return None
            return text.encode("utf-8")
        else:
            if not self.selected_file or not self.selected_file.is_file():
                output.update("Error: Please select a file from the tree first.")
                return None
            return self.selected_file.read_bytes()

    def action_unfocus_or_back(self) -> None:
        if self.focused and self.focused.id == "text_input":
            self.query_one("#input_mode", RadioSet).focus()
        else:
            self.app.pop_screen()

    def action_encrypt(self) -> None:
        output = self.query_one("#output", Static)
        data = self.get_input_bytes()
        if data is not None:
            self.is_file_mode = not self.query_one("#text_input").display
            self.last_key, self.last_iv, self.last_ciphertext = aes.encrypt_data(data)

            if self.is_file_mode and self.selected_file:
                # Only save .enc file when encrypting a file
                self.last_enc_path = Path(f"{self.selected_file.name}.enc")
                self.last_enc_path.write_bytes(self.last_ciphertext)
                self.query_one("#file_picker", DirectoryTree).reload()
                self.last_result = self.last_enc_path.name
                mode_info = f"Saved encrypted file: {self.last_enc_path.name}"
            else:
                self.last_enc_path = None
                self.last_result = self.last_ciphertext.hex()
                mode_info = "In-Memory Text (Zero disk footprint)"

            output.update(
                f"Encrypted with AES-CBC [{mode_info}]\n"
                f"Input size:           {len(data)} bytes\n"
                f"Key (hex):            {self.last_key.hex()}\n"
                f"IV (hex):             {self.last_iv.hex()}\n"
                f"Ciphertext size:      {len(self.last_ciphertext)} bytes\n"
                f"Press 's' to transmit to Receiver."
            )

    def action_copy(self) -> None:
        if not self.last_result:
            self.notify("Nothing to copy yet.", severity="warning")
            return
        self.app.copy_to_clipboard(self.last_result)
        label = f"{self.selected_file}" if self.is_file_mode else "ciphertext hex"
        self.notify(f"Copied {label} to clipboard")

    # TODO:
    def action_send(self) -> None:
        output = self.query_one("#output", Static)
        if not self.last_ciphertext or not self.last_key or not self.last_iv:
            output.update("Error: Encrypt a message or file with 'e' first!")
            return

        filename = (
            self.selected_file.name
            if (self.is_file_mode and self.selected_file)
            else None
        )

        # Send directly to ReceiveScreen (will be replaced by socket.write in network.py)
        rx_screen = self.app.get_screen("receive", ReceiveScreen)
        rx_screen.receive_transmission(
            key=self.last_key,
            iv=self.last_iv,
            ciphertext=self.last_ciphertext,
            filename=filename,
        )
        output.update(
            f"Transmitted {'file (' + filename + ')' if filename else 'in-memory text'} "
            f"({len(self.last_ciphertext)} bytes) to Receiver"
        )
        self.notify("Payload sent to Receiver!")


class ReceiveScreen(Screen):
    """Receiver workflow with RSA & DH setup, discovery listener and decryption keybinds."""

    BINDINGS = [
        ("k", "setup_rsa", "setup RSA-3072"),
        ("l", "listen", "start discovery"),
        ("d", "decrypt", "decrypt payload"),
        ("c", "copy", "copy result"),
        ("escape", "unfocus_or_back", "unfocus/back"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.selected_file: Path | None = None
        self.rsa_private_key = None
        self.rsa_public_key = None
        self.rsa_public_exponent = None
        self.rsa_public_key_size = None
        self.rsa_fingerprint: str | None = None
        self.is_file_mode: bool = False
        self.received_filename: str | None = None
        self.received_key: bytes | None = None
        self.received_iv: bytes | None = None
        self.received_ciphertext: bytes | None = None
        self.decrypted_bytes: bytes | None = None
        self.last_plaintext: str | None = None
        self._pending_logs: list[str] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(
            "1. Press [b]'k'[/b] to setup RSA-3072\n"
            "2. Press [b]'l'[/b] to listen on LAN / Relay\n"
            "3. Press [b]'d'[/b] to decrypt & preview incoming message or file",
            id="rx_instructions",
        )
        yield Log(id="rx_log", highlight=True)
        yield DirectoryTree("./", id="dirtree")
        yield Footer()

    def on_mount(self) -> None:
        self.sub_title = "[RECEIVE MODE]"
        rx_log = self.query_one("#rx_log", Log)
        rx_log.write_line(
            ":: ReceiveScreen ready. Press 'k' to generate RSA-3072 keys."
        )
        for line in self._pending_logs:
            rx_log.write_line(line)
        self._pending_logs.clear()
        log("ReceiveScreen mounted")
        # log("locals", locals())
        # log("children", children=self.children)
        # log("tree", self.tree)

    def write_rx_log(self, message: str) -> None:
        if self.is_mounted:
            self.query_one("#rx_log", Log).write_line(message)
        else:
            self._pending_logs.append(message)

    def receive_transmission(
        self,
        key: bytes,
        iv: bytes,
        ciphertext: bytes,
        filename: str | None = None,
    ) -> None:
        """Triggered when an encrypted payload arrives from Sender."""
        self.received_key = key
        self.received_iv = iv
        self.received_ciphertext = ciphertext
        self.received_filename = filename
        self.is_file_mode = filename is not None
        self.last_plaintext = None

        if filename:
            self.write_rx_log("")
            self.write_rx_log(
                f":: Incoming file: '{filename}' ({len(ciphertext)} bytes)"
            )
            self.write_rx_log("   Press 'd' to decrypt and save file to disk.")
            self.notify(f"Encrypted file '{filename}' received. Press 'd' to decrypt.")
        else:
            self.write_rx_log("")
            self.write_rx_log(f":: Incoming encrypted text ({len(ciphertext)} bytes)")
            self.write_rx_log(f"   Ciphertext (hex): {ciphertext[:32].hex()}...")
            self.write_rx_log("   Press 'd' to decrypt in-memory.")
            self.notify("Encrypted text received. Press 'd' to decrypt.")

    def on_directory_tree_file_selected(
        self, event: DirectoryTree.FileSelected
    ) -> None:
        """Preview any selected file from the right-hand DirectoryTree."""
        self.selected_file = event.path
        raw = event.path.read_bytes()
        self.write_rx_log("")
        self.write_rx_log(f":: Selected file: {event.path.name} ({len(raw)} bytes)")

        if event.path.suffix == ".enc":
            self.is_file_mode = True
            self.received_filename = event.path.name.removesuffix(".enc")
            self.received_ciphertext = raw
            self.write_rx_log(f"   Encrypted Hex: {raw[:36].hex()}...")
            self.write_rx_log("   Press 'd' to decrypt")
        else:
            preview = raw[:500].decode("utf-8", errors="replace")
            self.write_rx_log("--- FILE PREVIEW ---")
            self.write_rx_log(preview)
            self.write_rx_log("--------------------")

    def action_setup_rsa(self) -> None:
        self.write_rx_log("")
        self.write_rx_log(":: Generating 3072-bit RSA keypair in memory...")
        (
            self.rsa_private_key,
            self.rsa_public_key,
            self.rsa_fingerprint,
            self.rsa_public_exponent,
            self.rsa_public_key_size,
        ) = rsa.generate_keypair()
        self.write_rx_log(":: RSA-3072 Keypair Ready (In-Memory)")
        self.write_rx_log(f"\tPublic Key Fingerprint: {self.rsa_fingerprint}")
        self.write_rx_log(f"\tPublic Key Exponent (e): {self.rsa_public_exponent}")
        self.write_rx_log(f"\tPublic Key size (bits): {self.rsa_public_key_size}")
        self.write_rx_log("\tMax OAEP Payload:       318 bytes")
        self.write_rx_log(":: Press 'l' to become discoverable.")

    # TODO:
    def action_listen(self) -> None:
        if not self.rsa_private_key:
            self.write_rx_log("[!] Error: Press 'k' to setup your RSA keys first!")
            return
        self.write_rx_log("")
        self.write_rx_log(
            "[*] Listening for Sender on Local LAN (UDP 54545) and TCP Relay..."
        )

    def action_decrypt(self) -> None:
        if (
            not self.received_ciphertext
            or not self.received_key
            or not self.received_iv
        ):
            self.write_rx_log("!! Error: No encrypted payload in memory yet.")
            return

        try:
            decrypted_bytes = aes.decrypt_data(
                self.received_ciphertext, self.received_key, self.received_iv
            )
        except Exception as err:
            self.write_rx_log(f"!! Decryption failed: {err}")
            return

        if self.is_file_mode and self.received_filename:
            # File mode: save the decrypted file to disk and reload dirtree
            out_path = Path(f"decrypted_{self.received_filename}")
            out_path.write_bytes(decrypted_bytes)
            self.received_filename = out_path.name
            self.query_one("#dirtree", DirectoryTree).reload()
            self.write_rx_log("")
            self.write_rx_log(
                f":: DECRYPTED FILE SAVED: '{out_path.name}' ({len(decrypted_bytes)} bytes)"
            )
            self.write_rx_log("   Select it in the right tree to preview.")
            self.notify(f"Saved {out_path.name}")
        else:
            # Text mode: display strictly in-memory inside the Log
            self.last_plaintext = decrypted_bytes.decode("utf-8", errors="replace")
            self.write_rx_log("")
            self.write_rx_log(
                f":: DECRYPTED TEXT (In-Memory, {len(decrypted_bytes)} bytes):"
            )
            self.write_rx_log("----------------------------------------")
            self.write_rx_log(self.last_plaintext)
            self.write_rx_log("----------------------------------------")

    def action_copy(self) -> None:
        if self.is_file_mode:
            if not self.received_filename:
                self.notify("No filename to copy yet.", severity="warning")
                return
            self.app.copy_to_clipboard(self.received_filename)
            self.notify(f"Copied filename: {self.received_filename}")
        else:
            if self.last_plaintext:
                self.app.copy_to_clipboard(self.last_plaintext)
                self.notify("Copied decrypted plaintext to clipboard")
            elif self.received_ciphertext:
                self.app.copy_to_clipboard(self.received_ciphertext.hex())
                self.notify("Copied received ciphertext hex to clipboard")
            else:
                self.notify("Nothing to copy yet.", severity="warning")

    def action_unfocus_or_back(self) -> None:
        if self.focused and self.focused.id == "dirtree":
            self.set_focus(None)
        else:
            self.app.pop_screen()


class h4ndshake(App):
    """Main Textual App managing screens."""

    SCREENS = {
        "home": HomeScreen,
        "send": SendScreen,
        "receive": ReceiveScreen,
    }

    CSS = """
    HomeScreen {
        align: center middle;
    }

    #ascii {
        text-align: center;
        height: auto;
    }

    #welcome_box {
        text-align: center;
        height: auto;
    }

    #input_mode {
        layout: horizontal;
        height: auto;
    }

    #rx_instructions {
        width: 100%;
        text-align: center;
        padding: 1 2;
        border: round $accent;
    }

    #rx_log {
        height: 1fr;
        border: solid $panel;
        padding: 0 1;
    }

    #dirtree {
        width: 100%;
        height: 7;
        border-top: solid $accent;
    }

    """

    def on_mount(self) -> None:
        self.push_screen("home")


if __name__ == "__main__":
    app = h4ndshake()
    app.run()
