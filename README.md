# PennyLayne CLI (v0.1.0)

Open, hardware-agnostic command-line tool for the [PennyLayne](https://pennylayne.org) attribution standard. Generate local Ed25519 creator keypairs, stamp LoRA adapters and RAG packs with signed Credit Tags, verify SHA-256 provenance, and load verified GGUF adapters directly into Ollama.

## Installation (Python 3.10+)

```bash
git clone https://github.com/mlbaron322/pennylayne-cli.git
cd pennylayne-cli
python3 -m venv .venv
.venv/bin/pip install -e .
mkdir -p ~/.local/bin
ln -sf "$(pwd)/.venv/bin/pennylayne" ~/.local/bin/pennylayne
```

Ensure `~/.local/bin` is on your `PATH`:

```bash
grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.bashrc || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

## Quickstart

### 1. Initialize Creator Identity

Creates a local PKCS#8 Ed25519 private key at `~/.pennylayne/id_ed25519` (`0600` permissions) and writes your public handle to `~/.pennylayne/config.json`:

```bash
pennylayne init --name your_handle
```

### 2. Sign a LoRA or Dataset

Hashes the artifact (`SHA-256`), records base-model compatibility, per-1k-call rate, and optional upstream attribution splits (`10000` basis points = `100%`), and writes a signed `<artifact>.credit-tag.json` sidecar:

```bash
pennylayne sign ./build123d-tolerances.gguf \
  --base-model qwen2.5-coder:14b \
  --rate 0.25 \
  --upstream ed25519:3c10...88f9:1500
```

### 3. Verify Provenance Locally

Re-hashes the local file and verifies the Ed25519 signature against the primary creator's embedded public key:

```bash
pennylayne verify ./build123d-tolerances.gguf
```

### 4. Pull & Register in Ollama

Downloads an adapter and its `.credit-tag.json` from any HTTP(S) mirror or local path, aborts if the hash or signature fails, generates an Ollama `Modelfile`, and registers the model locally:

```bash
pennylayne pull https://example.org \
  --base-model qwen2.5-coder:14b
```

Pass `--no-ollama` to download, verify, and cache the files in `~/.pennylayne/modules/` without calling `ollama create`.

## Specification

Full protocol details, Credit Tag JSON schema, and early creator registration live at [https://pennylayne.org](https://pennylayne.org).
