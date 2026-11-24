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

# run application
./h4ndshake.py
```

## cryptographic design choices
- **Symmetric Encryption (AES-GCM):** Combine confidentiality and integrity into a single AEAD primitive with 128-bit tag verification
- **Asymmetric Key Wrapping (RSA-3072 OAEP):** Used to securely encrypt the ephemeral AES key. Restricted to payload size under 318 bytes.
- **Key Exchange (EDH):** Ephemeral Diffie-Hellman provides forward-secrecy; keys exist purely in volatile memory and purged upon session teardown.
- using [pyca/cryptography](https://cryptography.io/en/stable/random-numbers/) recommendation for random number generation

### sequences
```mermaid
sequenceDiagram
    autonumber
    actor S as Sender (SendScreen)
    participant N as Network Pipe (LAN / TCP Relay)
    actor R as Receiver (ReceiveScreen)

    rect rgb(40, 44, 52)
    Note over S,R: Phase 1: Out-of-Band Setup & Key Generation
    S<<-->>R: 1. Share Pre-Shared Key (PSK) / Auth Code out-of-band (Signal / WhatsApp)
    R->>R: 2. Press 'k': Generate ephemeral RSA-3072 & DHE keypairs in RAM
    R->>N: 3. Press 'l': Broadcast on Local LAN (UDP) & listen on TCP Relay
    end

    rect rgb(35, 50, 60)
    Note over S,R: Phase 2: Connection & Ephemeral Key Exchange (RSA + DHE)
    S->>N: Connect to Receiver (Local LAN first, Relay fallback)
    N->>R: Establish raw P2P byte stream
    R->>S: 4. Send RSA Public Key (e, n) + DHE Public Key (g^b mod p)
    S->>R: Send Sender DHE Public Key (g^a mod p)
    Note over S,R: Both peers derive shared 32-byte DHE session key via HKDF-SHA256
    end

    rect rgb(45, 40, 60)
    Note over S,R: Phase 3: In-Memory Text Canary (Channel Verification)
    S->>S: 5a. Press 'e': Encrypt test text with AES-GCM (bound to PSK)
    S->>S: Encrypt AES key with Receiver RSA-3072 Public Key (OAEP)
    S->>R: Press 's': Transmit [DHE-wrapped RSA(AES Key) + IV/Nonce + AES-GCM Ciphertext]
    R->>R: 6a. Press 'd': Unwrap with DHE key -> RSA Private Key -> AES-GCM + PSK
    R<<-->>S: Confirm test text matches out-of-band (Zero disk footprint)
    end

    rect rgb(35, 55, 45)
    Note over S,R: Phase 4: Authenticated File Transmission
    S->>S: 5b. Select file & press 'e': Encrypt file with fresh AES-GCM key + PSK
    S->>S: Encrypt AES key with RSA-3072 OAEP & wrap with DHE session key
    S->>R: Press 's': Stream encrypted file payload over pipe
    R->>R: 6b. Press 'd': Decrypt via DHE -> RSA-3072 -> AES-GCM (verify PSK & tag)
    R->>R: Write verified decrypted_<filename> to disk
    end
```

## development

### dependencies

Cryptography: [pyca/cryptography](https://cryptography.io/en/latest/); depends on [openssl](https://cryptography.io/en/latest/openssl/) \
Connection: [asyncio](https://docs.python.org/3/library/asyncio.html) depends on [socket](https://docs.python.org/3/library/socket.html)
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
pdoc ./crypto/*.py ./h4ndshake.py

# build docs (testing for production)
pdoc ./crypto/*.py ./h4ndshake.py -o docs/
# run http server after docs build
python3 -m http.server -d docs/
```

### packaging
[docs](https://packaging.python.org/en/latest/tutorials/packaging-projects/)

## future work
- update [Diffie-Hellman](./crypto/dh.py) to Elliptic-Curve (ECDH)
- use [drand](https://docs.drand.love/developer/) for random number generation (reduce local compute usage but introduce some latency)
- implement [Shamir Secret Sharing](https://dl.acm.org/doi/10.1145/359168.359176) option
- AES as stream cipher (CTR mode) to simulate OTP (Vernam) cipher
- El Gamal signature scheme (fresh key for each block, slower but more secure) using [pycryptodome](https://www.pycryptodome.org/src/public_key/elgamal)
- implement [PAKE-based](https://en.wikipedia.org/wiki/Password-authenticated_key_agreement) option
- option to use hardware key ([yubikey](https://github.com/Yubico/yubikey-manager)) to store public/private keys
- use PKI (certificates) for signatures/authentication
- implement [Post-Quantum Cryptography](https://csrc.nist.gov/Projects/post-quantum-cryptography)
- use AES-CBC with HMAC: longer 256-bit tag, but more complex (two distinct keys) and vulnerable to padding-oracle attacks
