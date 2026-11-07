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

### development

#### textual ui

see [devtools](https://textual.textualize.io/guide/devtools/) for more

```bash
# terminal A
textual console

# terminal B
textual run --dev h4ndshake
```

#### pdoc
```bash
# start local server without logos
pdoc ./crypto/*.py ./h4ndshake.py

# build docs (testing for production)
pdoc ./crypto/*.py ./h4ndshake.py -o docs/
# run http server after docs build
python3 -m http.server -d docs/
```

#### packaging
[docs](https://packaging.python.org/en/latest/tutorials/packaging-projects/)
