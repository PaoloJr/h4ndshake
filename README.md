<p align="center">
  <a href="https://paolojr.github.io/h4ndshake/"><img src="./assets/mask.png" width="204px" border="0" alt="h4ndshake"></a>
  <br>
  <strong style="text-align:center">h4ndshake</strong>
  <p align="center">Mr. Robot's file-sharing application</p>
</p>

## run

```bash
# install runtime dependencies
pip install -r requirements.txt

# run application (Receiver: './h4ndshake.py r' | Sender: './h4ndshake.py s')
./h4ndshake.py
```

### WAN / internet transfers (via SSH reverse tunnel)
Localhost (`127.0.0.1`) and LAN (`192.168.x.x`) transfers work directly without setup. To transfer over the internet across NAT/firewalls while keeping end-to-end encryption intact, forward the Receiver's port through a VPS with `GatewayPorts yes` enabled in `/etc/ssh/sshd_config` and TCP port `54545` open:

```bash
# on Receiver PC (forwards VPS:54545 -> local 127.0.0.1:54545; add -f to background)
ssh -v -N -R 0.0.0.0:54545:127.0.0.1:54545 user@VPS_IP
```
The Receiver can simultaneously accept connections from `127.0.0.1` (localhost), `192.168.x.x` (LAN, bypassing the VPS), or `VPS_IP` (WAN).

## cryptographic design choices
- **Symmetric Encryption (AES-256-GCM):** Stream-cipher mode - provides confidentiality, integrity, and authenticity into a single AEAD primitive with a 96-bit nonce, 128-bit (16-byte) authentication tag verification, and optional passphrase binding via Associated Data (AAD).
- **Asymmetric Encryption (RSA-3072 OAEP):** Inner key-wrapping layer using SHA-256 / MGF1-SHA256 to encrypt the 32-byte AES session key (restricted to payloads $\le 318$ bytes, outputting 384 bytes).
- **Key Exchange (DHE-3072 + HKDF-SHA256):** Diffie-Hellman Ephemeral derives a 256-bit shared key to wrap the RSA-encrypted AES key via AES-256-GCM. Keys exist purely in volatile RAM and are purged on exit (providing forward secrecy and deniable authentication).
- using [pyca/cryptography](https://cryptography.io/en/stable/random-numbers/) recommendation for random number generation

### sequences
```mermaid
sequenceDiagram
    autonumber
    actor S as Sender (Rich CLI: 's')
    participant N as Asyncio TCP Socket (network.py)
    actor R as Receiver (Rich CLI: 'r')

    rect rgb(40, 44, 52)
    Note over S,R: Phase 1: Receiver Ephemeral Key Setup & TCP Listener
    R->>R: Generate ephemeral RSA-3072 & DHE-3072 keypairs in RAM
    R->>R: Serialize public keys (PEM) & display 16-char SHA-256 RSA Fingerprint
    R->>N: Bind & listen on TCP port (default 54545, fallback prompt if busy)
    end

    rect rgb(45, 40, 60)
    Note over S,R: Phase 2: Sender Payload Selection & AES-256-GCM Encryption
    S->>S: Choose text ('t') or file ('f') & enter optional passphrase (AAD, min 12 chars)
    S->>S: Generate random 32B AES-256 key & 12B nonce
    S->>S: Encrypt payload with AES-256-GCM (+ optional AAD) -> Ciphertext + 16B GCM Tag
    S->>S: Enter Receiver IP/Host & TCP port
    end

    rect rgb(35, 50, 60)
    Note over S,R: Phase 3: TCP Handshake, Ephemeral DH Exchange & Double Key Wrapping
    S->>N: Open TCP connection to Receiver
    N->>S: Send length-prefixed (!II) Receiver RSA-3072 & DHE-3072 Public Keys (PEM)
    S->>S: Load peer keys & compute Receiver 16-char RSA Public-Key Fingerprint
    S->>S: Generate Sender ephemeral DHE-3072 keypair (y_S = g^x_S mod p) from Receiver (p, g)
    S->>S: Derive 32B DHE Shared Key via HKDF-SHA256
    S<<-->>R: Out-of-band check (Signal/WhatsApp): Confirm RSA Fingerprint ('y'/'n') & share optional AAD
    S->>S: Inner wrap: RSA-3072 OAEP encrypt 32B AES key -> 384B RSA ciphertext
    S->>S: Outer wrap: AES-256-GCM encrypt 384B RSA block with DHE Shared Key -> 12B Nonce + 400B (incl. 16B tag)
    S->>N: Send [4B len + Sender DHE PubKey | 12B DHE Nonce | 400B Wrapped Key | 12B AES Nonce | Ciphertext] + EOF
    end

    rect rgb(35, 55, 45)
    Note over S,R: Phase 4: Receiver Unwrapping, Verification & Authenticated Decryption
    N->>R: Unpack incoming wire frame, send 'ACK' to Sender & display wire summary
    R->>R: Prompt action ('y'=decrypt, 'n'=skip, 'q'=quit)
    R->>R: Derive identical 32B DHE Shared Key from Sender DHE PubKey via HKDF-SHA256
    R->>R: Outer unwrap: Verify 16B DHE-GCM tag & decrypt -> 384B RSA ciphertext
    R->>R: Inner unwrap: Decrypt via RSA-3072 Private Key (OAEP) -> recover 32B AES-256 key
    S<<-->>R: Principals can verify all 3: (1) RSA Fingerprint, (2) Derived DHE Shared Key & (3) Optional AAD
    R->>R: Enter optional passphrase (AAD, with retry on mismatch) & verify 16B payload AES-GCM tag
    R->>R: Preview authenticated plaintext in RAM & optionally save decrypted file to disk
    R->>R: Continue listening ('y') or quit ('n') & purge ephemeral keys from RAM
    end
```

## development

### dependencies

Cryptography: [pyca/cryptography](https://cryptography.io/en/latest/); depends on [openssl](https://cryptography.io/en/latest/openssl/) \
Connection: [asyncio](https://docs.python.org/3/library/asyncio.html) depends on [socket](https://docs.python.org/3/library/socket.html) \
UI (interative cli): [rich](https://github.com/Textualize/rich) \
Docs: [pdoc](https://pdoc.dev/docs/pdoc.html)

```bash
# optional: create and activate a virtual environment (linux)
python3 -m venv .venv
source .venv/bin/activate

# install runtime and development dependencies
pip install -r requirements-dev.txt
```

### pdoc
```bash
# start local server without logos
pdoc ./crypto/*.py ./network.py ./h4ndshake.py

# build docs (testing for production)
pdoc ./crypto/*.py ./network.py ./h4ndshake.py -o docs/
# run http server after docs build
python3 -m http.server -d docs/
```

### packaging
[docs](https://packaging.python.org/en/latest/tutorials/packaging-projects/)

## future work
- update [Diffie-Hellman](./crypto/dh.py) to Elliptic-Curve (ECDH)
- use [drand](https://docs.drand.love/developer/) for random number generation (reduce local compute usage but introduce some latency)
- integrate a TCP transit relay with [Magic Wormhole Transit Relay](https://github.com/magic-wormhole/magic-wormhole-transit-relay) ([docs](https://magic-wormhole.readthedocs.io/en/latest/transit.html)) or [coturn](https://github.com/coturn/coturn) RFC 6062 TCP TURN server) for WAN NAT traversal
- implement [PKI](https://cryptography.io/en/latest/x509/) option
- implement [Shamir Secret Sharing](https://dl.acm.org/doi/10.1145/359168.359176) option
- El Gamal signature scheme (fresh key for each block, slower but more secure) using [pycryptodome](https://www.pycryptodome.org/src/public_key/elgamal)
- implement [PAKE-based](https://en.wikipedia.org/wiki/Password-authenticated_key_agreement) option
- option to use hardware key ([yubikey](https://github.com/Yubico/yubikey-manager)) to store public/private keys
- implement [Post-Quantum Cryptography](https://csrc.nist.gov/Projects/post-quantum-cryptography)
