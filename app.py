#!/usr/bin/env python3
from pathlib import Path

from textual.app import App, ComposeResult
from textual.widgets import (
    DirectoryTree,
    Footer,
    Header,
    Input,
    OptionList,
    Static,
)
from textual.widgets.option_list import Option

import aes


class h4ndshake(App):
    """Textual UI"""

    BINDINGS = [
        ("c", "copy", "copy result"),
        ("e", "encrypt", "encrypt"),
        ("d", "decrypt", "decrypt"),
        ("s", "send", "send"),
        ("r", "receive", "receive"),
        ("escape", "unfocus", "unfocus"),
    ]

    def __init__(self):
        super().__init__()
        self.selected_file: Path | None = None
        # Store the last key, IV, and ciphertext in memory for testing decrypt
        self.last_key: bytes | None = None
        self.last_iv: bytes | None = None
        self.last_ciphertext: bytes | None = None
        self.last_result: str | None = None

    def compose(self) -> ComposeResult:
        yield Header()

        yield OptionList(
            Option("Text Input", id="mode_text", disabled=False),
            None,
            Option("File Picker", id="mode_file", disabled=False),
            id="input_mode",
        )

        yield Input(
            placeholder="Enter message to encrypt or hex to decrypt...", id="text_input"
        )
        yield DirectoryTree("./", id="file_picker")

        yield Static("Output will appear here.", id="output")
        yield Footer()

    def on_mount(self) -> None:
        # text input selected first, hide file-picker
        self.query_one("#file_picker").display = False

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        is_text_mode = event.option.id == "mode_text"
        text_input = self.query_one("#text_input", Input)
        file_picker = self.query_one("#file_picker", DirectoryTree)

        text_input.display = is_text_mode
        file_picker.display = not is_text_mode

        if is_text_mode:
            text_input.focus()
        else:
            file_picker.focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Pressing Enter in the text box locks in the text and enables e/d/s/r keybinds."""
        self.action_unfocus()
        self.query_one("#output", Static).update(
            f"Ready with input ({len(event.value)} chars). Press 'e' to encrypt or 'd' to decrypt."
        )

    def on_directory_tree_file_selected(
        self, event: DirectoryTree.FileSelected
    ) -> None:
        self.selected_file = event.path
        self.query_one("#output", Static).update(f"Selected file: {event.path}")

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

    def action_unfocus(self) -> None:
        self.query_one("#input_mode", OptionList).focus()

    def action_copy(self) -> None:
        if not self.last_result:
            self.notify("Nothing to copy yet.", severity="warning")
            return
        self.copy_to_clipboard(self.last_result)
        self.notify("Copied result to clipboard")

    def action_encrypt(self) -> None:
        output = self.query_one("#output", Static)
        data = self.get_input_bytes()
        if data is not None:
            self.last_key, self.last_iv, self.last_ciphertext = aes.encrypt_data(data)
            self.last_result = self.last_ciphertext.hex()
            output.update(
                f"Encrypted with AES-CBC\n"
                f"Input size:           {len(data)} bytes\n"
                f"Key (hex):            {self.last_key.hex()}\n"
                f"IV (hex):             {self.last_iv.hex()}\n"
                f"Ciphertext (result):  {self.last_ciphertext.hex()}\n"
                f"Ciphertext size:      {len(self.last_ciphertext)} bytes"
            )

    def action_decrypt(self) -> None:
        output = self.query_one("#output", Static)
        text_input = self.query_one("#text_input", Input)

        ciphertext = self.last_ciphertext
        if text_input.display and text_input.value.strip():
            try:
                ciphertext = bytes.fromhex(text_input.value.strip())
                text_input.clear()
            except ValueError:
                output.update("Error: Input is not valid hex to decrypt.")
                return

        if not ciphertext or not self.last_key or not self.last_iv:
            output.update("Error: Nothing encrypted in memory yet (or provide key/IV).")
            return

        try:
            plaintext = aes.decrypt_data(ciphertext, self.last_key, self.last_iv)
            self.last_result = plaintext.decode("utf-8", errors="replace")
            output.update(
                f"Decrypted (AES-CBC)\n"
                f"Ciphertext (hex):     {ciphertext.hex()}\n"
                f"Plaintext (result):   {self.last_result}\n"
                f"Plaintext size:       {len(plaintext)} bytes"
            )
        except Exception as err:
            output.update(f"Error: Decryption failed ({err}).")

    # TODO:
    def action_send(self) -> None:
        self.query_one("#output", Static).update("Send: Not implemented yet.")

    # TODO:
    def action_receive(self) -> None:
        self.query_one("#output", Static).update("Receive: Not implemented yet.")


if __name__ == "__main__":
    app = h4ndshake()
    app.run()
