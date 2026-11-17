#!/usr/bin/env python3
from pathlib import Path

from textual import log, work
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

import network
from crypto import aes, dh, rsa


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
        self.last_nonce: bytes | None = None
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
            self.last_key, self.last_nonce, self.last_ciphertext, p_len, c_len = (
                aes.encrypt_data(data)
            )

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
                mode_info = "In-Memory Text"

            output.update(
                f"Encrypted with AES-GCM [{mode_info}]\n"
                f"Plaintext size:       {len(data)} bytes\n"
                f"Ciphertext size:      {c_len} bytes (includes 16-byte auth tag)\n"
                f"Key (hex):            {self.last_key.hex()}\n"
                f"Nonce (hex):          {self.last_nonce.hex()}\n"
                f"Press 's' to transmit to Receiver."
            )

    def action_copy(self) -> None:
        if not self.last_result:
            self.notify("Nothing to copy yet.", severity="warning")
            return
        self.app.copy_to_clipboard(self.last_result)
        label = f"{self.selected_file}" if self.is_file_mode else "ciphertext hex"
        self.notify(f"Copied {label} to clipboard")

    async def action_send(self) -> None:
        output = self.query_one("#output", Static)
        if not self.last_ciphertext or not self.last_key or not self.last_nonce:
            output.update("Error: Encrypt a message or file with 'e' first!")
            return

        filename = (
            self.selected_file.name
            if (self.is_file_mode and self.selected_file)
            else None
        )

        success = await network.send_payload_to_peer(
            self.last_key, self.last_nonce, self.last_ciphertext
        )

        if success:
            output.update(
                f"Transmitted {'file (' + filename + ')' if filename else 'in-memory text'} "
                f"({len(self.last_ciphertext)} bytes) to Receiver successfully!"
            )
            self.notify("Payload sent over network!")
        else:
            output.update("Error: Connection refused. Ensure Receiver is listening.")
            self.notify("Transmission failed", severity="error")


class ReceiveScreen(Screen):
    """Receiver workflow with RSA & DH setup, discovery listener and decryption keybinds."""

    BINDINGS = [
        ("k", "setup_keys", "setup RSA & DH"),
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
        self.rsa_fingerprint: str | None = None
        self.dh_private_key = None
        self.dh_public_key = None
        self.dh_x_masked: str | None = None
        self.is_file_mode: bool = False
        self.received_filename: str | None = None
        self.received_key: bytes | None = None
        self.received_nonce: bytes | None = None
        self.received_ciphertext: bytes | None = None
        self.last_plaintext: str | None = None
        self._pending_logs: list[str] = []
        self._listener_task = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(
            "1. Press [b]'k'[/b] to setup RSA-3072\n"
            "2. Press [b]'l'[/b] to listen on LAN / Relay\n"
            "3. Press [b]'d'[/b] to decrypt & preview incoming message or file",
            id="rx_instructions",
        )
        yield Log(id="rx_log", highlight=True)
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

    def action_setup_keys(self) -> None:
        self.write_rx_log("")
        self.write_rx_log(
            ":: Generating ephemeral RSA-3072 & DHE keypairs in memory..."
        )

        (
            self.rsa_private_key,
            self.rsa_public_key,
            self.rsa_fingerprint,
            rsa_fp_hash,
            rsa_exponent,
            rsa_modulus,
            rsa_key_size,
            rsa_p_masked,
            rsa_q_masked,
            rsa_d_masked,
        ) = rsa.generate_keypair()

        (
            self.dh_private_key,
            self.dh_public_key,
            self.dh_x_masked,
            dh_bits,
            dh_p,
            dh_g,
            dh_y,
        ) = dh.generate_keypair()

        self.write_rx_log(":: In-memory cryptographic primitives ready")
        self.write_rx_log(
            f"   RSA Public-Key Fingerprint:    {self.rsa_fingerprint} ({rsa_fp_hash})"
        )
        self.write_rx_log(f"   RSA Public Exponent 'e':       {rsa_exponent}")
        self.write_rx_log(
            f"   RSA Public Modulus n (hex):    0x{hex(rsa_modulus)[2:10]}... ({rsa_modulus.bit_length()} bits)"
        )
        self.write_rx_log(f"   RSA Private key size:          {rsa_key_size} bits")
        self.write_rx_log(f"   RSA Private 'p':               {rsa_p_masked}")
        self.write_rx_log(f"   RSA Private 'q':               {rsa_q_masked}")
        self.write_rx_log(f"   RSA Private 'd':               {rsa_d_masked}")
        self.write_rx_log(f"   DHE Public Generator 'g':      {dh_g}")
        self.write_rx_log(f"   DHE Private Exponent 'x':      {self.dh_x_masked}")

    def handle_network_payload(self, data: bytes) -> None:
        """Callback triggered when network.py receives TCP bytes from a Sender."""
        if len(data) < 44:
            self.write_rx_log("!! Error: Received malformed packet.")
            return
        # unpack payload
        key = data[:32]
        nonce = data[32:44]
        ciphertext = data[44:]

        self.received_key = key
        self.received_nonce = nonce
        self.received_ciphertext = ciphertext
        self.is_file_mode = False
        self.last_plaintext = None

        self.write_rx_log("")
        self.write_rx_log(f":: [TCP SOCKET] Received payload ({len(ciphertext)} bytes)")
        self.write_rx_log(f"   AES Key (hex):    {key.hex()}")
        self.write_rx_log(f"   AES Nonce (hex):  {nonce.hex()}")
        self.write_rx_log("   Press 'd' to decrypt.")
        self.notify("Encrypted payload received over network!")

    @work(exclusive=True)
    async def action_listen(self) -> None:
        if not self.rsa_private_key or not self.dh_private_key:
            self.write_rx_log("!! Error: Press 'k' to setup your keys first!")
            return
        if self._listener_task and not self._listener_task.done():
            self.write_rx_log(":: Listener is already running.")
            return

        self.write_rx_log("")
        self.write_rx_log(":: Listening on TCP port 54545 for incoming connection...")
        self.notify("Listening on port 54545...")

        try:
            key, nonce, ciphertext = await network.receive_payload_from_peer()
        except Exception as err:
            self.write_rx_log(f"!! Network error: {err}")
            return

        self.received_key = key
        self.received_nonce = nonce
        self.received_ciphertext = ciphertext
        self.is_file_mode = False
        self.last_plaintext = None

        self.write_rx_log(f":: [TCP SOCKET] Received payload ({len(ciphertext)} bytes)")
        self.write_rx_log(f"   AES Key (hex):    {key.hex()}")
        self.write_rx_log(f"   AES Nonce (hex):  {nonce.hex()}")
        self.write_rx_log("   Press 'd' to decrypt.")
        self.notify("Encrypted payload received over network!")

    def action_decrypt(self) -> None:
        if (
            not self.received_ciphertext
            or not self.received_key
            or not self.received_nonce
        ):
            self.write_rx_log(
                "!! Error: No encrypted payload in memory or selected yet."
            )
            return

        try:
            decrypted_bytes, tag_len, plain_len = aes.decrypt_data(
                self.received_ciphertext, self.received_key, self.received_nonce
            )
        except Exception as err:
            self.write_rx_log(f"!! Decryption failed: {err}")
            return

        self.last_plaintext = decrypted_bytes.decode("utf-8", errors="replace")
        self.write_rx_log("")
        self.write_rx_log(f":: Decrypted & Authenticated ({plain_len} bytes):")
        self.write_rx_log("----------------------------------------")
        self.write_rx_log(self.last_plaintext)
        self.write_rx_log("----------------------------------------")
        self.write_rx_log(f":: AES-GCM Authentication Tag Verified ({tag_len} bytes)")
        self.notify("Payload successfully decrypted and verified")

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
        if self.focused:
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

    """

    def on_mount(self) -> None:
        self.push_screen("home")


if __name__ == "__main__":
    app = h4ndshake()
    app.run()
