import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pennylayne.cli import (
    cmd_init,
    cmd_sign,
    pubkey_handle,
    verify_pair,
    verify_registry_headers,
)


class TestEd25519Verification(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_verify_registry_headers_valid_and_tampered(self) -> None:
        priv = Ed25519PrivateKey.generate()
        signer = pubkey_handle(priv.public_key())
        cid = "sha256:748d6d56189dc346c07d81e528b2ddab7b569814e2d825cf83115856cf4aa42b"
        sig_hex = priv.sign(cid.encode("utf-8")).hex()

        headers = {
            "X-PennyLayne-CID": cid,
            "X-PennyLayne-Author": "Marcus",
            "X-PennyLayne-Signer": signer,
            "X-PennyLayne-Signature": f"sig_ed25519_{sig_hex}",
        }

        verified_cid, author, verified_signer = verify_registry_headers(headers)
        self.assertEqual(verified_cid, cid)
        self.assertEqual(author, "Marcus")
        self.assertEqual(verified_signer, signer)

        tampered_cid = dict(headers)
        tampered_cid["X-PennyLayne-CID"] = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        with self.assertRaises(ValueError):
            verify_registry_headers(tampered_cid)

        bad_sig = dict(headers)
        bad_sig["X-PennyLayne-Signature"] = "sig_ed25519_" + ("00" * 64)
        with self.assertRaises(ValueError):
            verify_registry_headers(bad_sig)

    def test_verify_pair_sign_and_tamper_detection(self) -> None:
        import pennylayne.cli as cli_mod

        orig_home = cli_mod.HOME_DIR
        orig_priv = cli_mod.PRIV_KEY_PATH
        orig_pub = cli_mod.PUB_KEY_PATH
        orig_cfg = cli_mod.CONFIG_PATH
        orig_cache = cli_mod.CACHE_DIR

        try:
            cli_mod.HOME_DIR = self.root / ".pennylayne"
            cli_mod.PRIV_KEY_PATH = cli_mod.HOME_DIR / "id_ed25519"
            cli_mod.PUB_KEY_PATH = cli_mod.HOME_DIR / "id_ed25519.pub"
            cli_mod.CONFIG_PATH = cli_mod.HOME_DIR / "config.json"
            cli_mod.CACHE_DIR = cli_mod.HOME_DIR / "modules"

            cmd_init(SimpleNamespace(name="Tester", force=True))

            artifact = self.root / "sample_adapter.bin"
            artifact.write_bytes(b"pennylayne-test-weights-v1")

            cmd_sign(
                SimpleNamespace(
                    artifact=str(artifact),
                    name="sample-adapter",
                    type="lora_adapter",
                    base_model="qwen2.5-coder:14b",
                    rate="0.00",
                    license="PL-ATTR-1.0",
                    upstream=None,
                )
            )

            tag_path = Path(f"{artifact}.credit-tag.json")
            tag = verify_pair(artifact, tag_path)
            self.assertEqual(tag["name"], "sample-adapter")

            # Tamper with artifact bytes -> SHA-256 check must fail
            artifact.write_bytes(b"corrupted-weights")
            with self.assertRaises(ValueError):
                verify_pair(artifact, tag_path)
        finally:
            cli_mod.HOME_DIR = orig_home
            cli_mod.PRIV_KEY_PATH = orig_priv
            cli_mod.PUB_KEY_PATH = orig_pub
            cli_mod.CONFIG_PATH = orig_cfg
            cli_mod.CACHE_DIR = orig_cache


if __name__ == "__main__":
    unittest.main()
