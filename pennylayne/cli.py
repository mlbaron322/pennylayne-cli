import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

HOME_DIR = Path.home() / ".pennylayne"
PRIV_KEY_PATH = HOME_DIR / "id_ed25519"
PUB_KEY_PATH = HOME_DIR / "id_ed25519.pub"
CONFIG_PATH = HOME_DIR / "config.json"
CACHE_DIR = HOME_DIR / "modules"
TOKENS_PATH = HOME_DIR / "tokens.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_payload(tag: dict) -> bytes:
    unsigned = {k: v for k, v in tag.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def pubkey_handle(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return f"ed25519:{raw.hex()}"


def load_private_key() -> Ed25519PrivateKey:
    if not PRIV_KEY_PATH.exists():
        sys.exit("Error: No keypair found. Run 'pennylayne init' first.")
    return serialization.load_pem_private_key(PRIV_KEY_PATH.read_bytes(), password=None)


def cmd_init(args: argparse.Namespace) -> None:
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    if PRIV_KEY_PATH.exists() and not args.force:
        print(f"Keypair already exists at {PRIV_KEY_PATH}. Use --force to overwrite.")
        return

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    PRIV_KEY_PATH.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    os.chmod(PRIV_KEY_PATH, 0o600)

    handle = pubkey_handle(pub)
    PUB_KEY_PATH.write_text(handle + "\n", encoding="utf-8")

    config = {"creator_name": args.name or os.getenv("USER", "builder"), "handle": handle}
    CONFIG_PATH.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")

    print("Initialized PennyLayne creator identity:")
    print(f"  Name:   {config['creator_name']}")
    print(f"  Handle: {handle}")
    print(f"  Key:    {PRIV_KEY_PATH}")


def cmd_sign(args: argparse.Namespace) -> None:
    artifact = Path(args.artifact).resolve()
    if not artifact.is_file():
        sys.exit(f"Error: Artifact not found: {artifact}")

    priv = load_private_key()
    handle = pubkey_handle(priv.public_key())
    digest = sha256_file(artifact)

    authors = []
    upstream_bps_total = 0

    for item in args.upstream or []:
        try:
            up_handle, bps_str = item.rsplit(":", 1)
            bps = int(bps_str)
        except ValueError:
            sys.exit(f"Error: Invalid --upstream format '{item}'. Use HANDLE:BPS")
        upstream_bps_total += bps
        authors.append({"handle": up_handle, "role": "upstream_contributor", "share_bps": bps})

    if upstream_bps_total > 10000:
        sys.exit("Error: Total upstream share_bps cannot exceed 10000 (100%).")

    authors.insert(0, {"handle": handle, "role": "primary_creator", "share_bps": 10000 - upstream_bps_total})

    tag = {
        "spec": "pennylayne/v0.1",
        "module_type": args.type,
        "name": args.name or artifact.stem,
        "base_model": args.base_model,
        "artifact_filename": artifact.name,
        "artifact_sha256": digest,
        "authors": authors,
        "terms": {
            "license": args.license,
            "rate_usd_per_1k_calls": str(args.rate),
            "settlement": "pluggable-micropayment-rail",
        },
    }

    sig_bytes = priv.sign(canonical_payload(tag))
    tag["signature"] = f"sig_ed25519_{base64.b64encode(sig_bytes).decode('ascii')}"

    tag_path = Path(f"{artifact}.credit-tag.json")
    tag_path.write_text(json.dumps(tag, indent=2) + "\n", encoding="utf-8")

    print(f"Signed {artifact.name}")
    print(f"  SHA-256:    {digest}")
    print(f"  Credit Tag: {tag_path}")


def verify_pair(artifact: Path, tag_path: Path) -> dict:
    if not artifact.is_file():
        raise ValueError(f"Missing artifact file: {artifact}")
    if not tag_path.is_file():
        raise ValueError(f"Missing credit tag file: {tag_path}")

    tag = json.loads(tag_path.read_text(encoding="utf-8"))
    actual_sha = sha256_file(artifact)
    if actual_sha != tag.get("artifact_sha256"):
        raise ValueError(f"SHA-256 mismatch!\n  Expected: {tag.get('artifact_sha256')}\n  Actual:   {actual_sha}")

    authors = tag.get("authors", [])
    if not authors or not authors[0].get("handle", "").startswith("ed25519:"):
        raise ValueError("Missing valid primary creator Ed25519 handle in Credit Tag.")

    pub_hex = authors[0]["handle"].split(":", 1)[1]
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))

    sig_field = tag.get("signature", "")
    if not sig_field.startswith("sig_ed25519_"):
        raise ValueError("Unsupported or missing signature format.")
    sig_bytes = base64.b64decode(sig_field.removeprefix("sig_ed25519_"))

    try:
        pub.verify(sig_bytes, canonical_payload(tag))
    except InvalidSignature as exc:
        raise ValueError("Cryptographic Ed25519 signature verification FAILED.") from exc

    return tag


def cmd_verify(args: argparse.Namespace) -> None:
    artifact = Path(args.artifact).resolve()
    tag_path = Path(args.tag).resolve() if args.tag else Path(f"{artifact}.credit-tag.json")

    try:
        tag = verify_pair(artifact, tag_path)
    except ValueError as e:
        sys.exit(f"VERIFICATION FAILED: {e}")

    print(f"VERIFIED: {tag.get('name')} ({tag.get('spec')})")
    print(f"  Base Model: {tag.get('base_model')}")
    print(f"  SHA-256:    {tag.get('artifact_sha256')}")
    for author in tag.get("authors", []):
        pct = author["share_bps"] / 100.0
        print(f"  Author:     {author['handle']} ({author['role']}, {pct:.2f}%)")


def fetch_resource(src: str, dest: Path) -> None:
    if src.startswith(("http://", "https://")):
        urllib.request.urlretrieve(src, dest)
    else:
        src_path = Path(src).resolve()
        if not src_path.is_file():
            raise FileNotFoundError(f"Source file not found: {src_path}")
        shutil.copy2(src_path, dest)


def verify_registry_headers(headers) -> tuple[str, str, str]:
    cid = (headers.get("X-PennyLayne-CID") or "").strip()
    signer = (headers.get("X-PennyLayne-Signer") or "").strip()
    sig = (headers.get("X-PennyLayne-Signature") or "").strip()
    author = (headers.get("X-PennyLayne-Author") or "unknown").strip()

    if not cid or not signer.startswith("ed25519:") or not sig.startswith("sig_ed25519_"):
        raise ValueError("Missing X-PennyLayne-CID, X-PennyLayne-Signer, or X-PennyLayne-Signature headers.")

    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer.split(":", 1)[1]))
    sig_bytes = bytes.fromhex(sig.removeprefix("sig_ed25519_"))
    try:
        pub.verify(sig_bytes, cid.encode("utf-8"))
    except InvalidSignature as exc:
        raise ValueError("Ed25519 signature verification FAILED for " + cid) from exc

    return cid, author, signer


def load_saved_tokens() -> dict:
    if TOKENS_PATH.exists():
        try:
            return json.loads(TOKENS_PATH.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def save_token(slug: str, cid: str, token: str) -> None:
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    tokens = load_saved_tokens()
    tokens[slug] = token
    if cid:
        tokens[cid] = token
    TOKENS_PATH.write_text(json.dumps(tokens, indent=2) + "\n", encoding="utf-8")


def pull_registry_skill(slug: str, args: argparse.Namespace) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    base = (args.registry or ("https://" + "pennylayne.org")).rstrip("/")
    tokens = load_saved_tokens()
    token = (getattr(args, "token", None) or os.getenv("PENNYLAYNE_TOKEN") or tokens.get(slug) or "").strip()
    query = f"?token={urllib.parse.quote(token)}" if token else ""
    url = f"{base}/api/pull/{urllib.parse.quote(slug)}{query}"
    req = urllib.request.Request(url, headers={"User-Agent": "pennylayne-cli/0.1"})

    try:
        with urllib.request.urlopen(req) as resp:
            body = resp.read().decode("utf-8")
            cid, author, signer = verify_registry_headers(resp.headers)
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace").strip()
        if e.code == 402:
            sys.exit(f"Payment required: unlock '{slug}' on pennylayne.org/feed/ and re-run with --token <receipt>")
        sys.exit(f"Pull failed (HTTP {e.code}): {detail}")
    except ValueError as e:
        sys.exit(f"ABORTED (Signature check failed): {e}")

    safe_name = slug.replace(":", "_").replace("/", "_")
    dest_md = CACHE_DIR / f"{safe_name}.md"
    dest_md.write_text(body, encoding="utf-8")
    if token:
        save_token(slug, cid, token)

    print(f"VERIFIED: {slug} by {author}")
    print(f"  CID:    {cid}")
    print(f"  Signer: {signer}")
    print(f"  Cached: {dest_md}")

    if not args.run:
        return

    if shutil.which("ollama") is None:
        sys.exit("Error: 'ollama' not found in PATH.")

    model = args.model or args.base_model or "qwen2.5-coder:14b"
    user_prompt = args.prompt or "Summarize this verified skill and explain how to apply it."
    full_prompt = f"Verified PennyLayne Skill Context:\n\n{body}\n\nTask: {user_prompt}"
    print(f"Running in Ollama ({model})...\n")
    subprocess.run(["ollama", "run", model, full_prompt], check=True)


def cmd_pull(args: argparse.Namespace) -> None:
    src = args.source
    is_adapter_path = (
        src.startswith(("http://", "https://"))
        or "/" in src
        or src.endswith((".safetensors", ".gguf", ".bin"))
    )
    if not is_adapter_path:
        pull_registry_skill(src, args)
        return

    if not args.base_model:
        sys.exit("Error: --base-model is required when pulling a raw LoRA adapter file.")

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tag_src = args.tag_url or f"{src}.credit-tag.json"

    filename = Path(src.split("?")[0]).name
    dest_artifact = CACHE_DIR / filename
    dest_tag = CACHE_DIR / f"{filename}.credit-tag.json"

    print(f"Fetching artifact from {src}...")
    fetch_resource(src, dest_artifact)
    print(f"Fetching Credit Tag from {tag_src}...")
    fetch_resource(tag_src, dest_tag)

    try:
        tag = verify_pair(dest_artifact, dest_tag)
    except ValueError as e:
        dest_artifact.unlink(missing_ok=True)
        dest_tag.unlink(missing_ok=True)
        sys.exit(f"ABORTED (Signature check failed): {e}")

    print(f"Verified signature for '{tag.get('name')}'.")

    if args.no_ollama:
        print(f"Saved verified module to {dest_artifact}")
        return

    if shutil.which("ollama") is None:
        sys.exit("Error: 'ollama' not found in PATH. Re-run with --no-ollama to keep files cached.")

    ollama_name = args.ollama_name or f"pl-{tag.get('name', dest_artifact.stem)}"
    modelfile_path = CACHE_DIR / f"Modelfile.{ollama_name}"
    modelfile_path.write_text(f"FROM {args.base_model}\nADAPTER {dest_artifact}\n", encoding="utf-8")

    print(f"Registering '{ollama_name}' in Ollama (FROM {args.base_model})...")
    subprocess.run(["ollama", "create", ollama_name, "-f", str(modelfile_path)], check=True)
    print(f"Ready! Run locally with: ollama run {ollama_name}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="pennylayne", description="PennyLayne v0.1 CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate local Ed25519 creator keypair")
    p_init.add_argument("--name", help="Creator display name or handle")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing keypair")
    p_init.set_defaults(func=cmd_init)

    p_sign = sub.add_parser("sign", help="Hash and sign a LoRA or dataset with a Credit Tag")
    p_sign.add_argument("artifact", help="Path to .safetensors, .gguf, or dataset file")
    p_sign.add_argument("--name", help="Module name")
    p_sign.add_argument("--type", default="lora_adapter", help="Module type")
    p_sign.add_argument("--base-model", required=True, help="Target base model")
    p_sign.add_argument("--rate", default="0.00", help="USD rate per 1,000 local calls")
    p_sign.add_argument("--license", default="PL-ATTR-1.0", help="License identifier")
    p_sign.add_argument("--upstream", action="append", help="Upstream attribution split as HANDLE:BPS")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="Verify artifact SHA-256 and Ed25519 Credit Tag signature")
    p_verify.add_argument("artifact", help="Path to local artifact file")
    p_verify.add_argument("--tag", help="Explicit path to .credit-tag.json sidecar")
    p_verify.set_defaults(func=cmd_verify)

    p_pull = sub.add_parser("pull", help="Pull and verify a signed skill or LoRA adapter")
    p_pull.add_argument("source", help="Registry slug/CID or path/URL to signed adapter")
    p_pull.add_argument("--run", action="store_true", help="Pipe verified skill context straight into Ollama")
    p_pull.add_argument("--model", default="qwen2.5-coder:14b", help="Ollama model for --run (default: qwen2.5-coder:14b)")
    p_pull.add_argument("--prompt", help="Optional prompt when using --run")
    p_pull.add_argument("--token", help="Unlock receipt token for paid works (cached in ~/.pennylayne/tokens.json)")
    p_pull.add_argument("--registry", help="Registry base URL (default: https://pennylayne.org)")
    p_pull.add_argument("--tag-url", help="Explicit URL/path to .credit-tag.json")
    p_pull.add_argument("--base-model", help="Local Ollama base model name for LoRA adapters")
    p_pull.add_argument("--ollama-name", help="Custom model tag name in Ollama")
    p_pull.add_argument("--no-ollama", action="store_true", help="Download and verify only")
    p_pull.set_defaults(func=cmd_pull)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
