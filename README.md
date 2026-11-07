# h4ndshake
Mr. Robot's file-sharing application

## dependencies

UI: [textual](https://textual.textualize.io/) \
Cryptography: [pyca/cryptography](https://cryptography.io/en/latest/) \
Connection: [socket](https://docs.python.org/3/library/socket.html) and [asyncio](https://docs.python.org/3/library/asyncio.html) \
Docs: [pdoc](https://pdoc.dev/docs/pdoc.html)

```bash
pip install textual textual-dev textual-serve textual-web cryptography pdoc
```

## run

```bash
./h4ndshake
```

_run in browser_
```bash
textual serve h4dnshake
```

### debugging
see [devtools](https://textual.textualize.io/guide/devtools/) for more

```bash
# terminal A
textual console

# terminal B
textual run --dev h4ndshake
```
