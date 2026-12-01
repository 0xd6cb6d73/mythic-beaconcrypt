"""Check backend selection in the real runners' shared payload configuration."""

from pathlib import Path
from types import SimpleNamespace
import unittest

from test_poseidon import (BEACONCRYPT_SELECTION, WASM_RUNTIME_MARKER, advertised_build_parameters,
                           beaconcrypt_backend, verify_beaconcrypt_backend)
from test_p2p import (callback_crypto, callback_for, crypto_selection, matrix_cases,
                     profile_beaconcrypt_backend)


class BackendSelectionTests(unittest.TestCase):
    def test_one_scheme_and_a_build_parameter_select_each_backend(self):
        original = {"architecture": "ARM_x64", "mode": "default", "static": False}
        for backend in ("native", "wasm"):
            with self.subTest(backend=backend):
                selected = advertised_build_parameters(original, backend)
                self.assertEqual(dict((item["name"], item["value"]) for item in selected),
                                 dict(original, beaconcrypt_backend=backend))
                self.assertNotIn("beaconcrypt_backend", original)
                self.assertEqual(crypto_selection("beaconcrypt"), "provider:beaconcrypt:beaconcrypt")
                self.assertEqual(BEACONCRYPT_SELECTION, "provider:beaconcrypt:beaconcrypt")
                self.assertEqual(callback_crypto("beaconcrypt"), "beaconcrypt")

    def test_non_beaconcrypt_payloads_keep_their_original_build_parameters(self):
        original = {"architecture": "AMD_x64", "mode": "default"}
        for crypto in ("none", "aes256_hmac"):
            with self.subTest(crypto=crypto):
                selected = advertised_build_parameters(original)
                self.assertEqual(selected,
                                 [{"name": name, "value": value} for name, value in original.items()])
                self.assertEqual(crypto_selection(crypto), crypto)
                self.assertEqual(callback_crypto(crypto), crypto)

    def test_callback_requires_the_beaconcrypt_scheme(self):
        row = {"crypto_type": "beaconcrypt", "architecture": "amd64",
               "loadedcommands": [{"command": {"cmd": "pwd"}}]}
        client = SimpleNamespace(graphql=lambda query, variables: {"callback": [row]})
        for backend in ("native", "wasm"):
            agent = {"process": SimpleNamespace(poll=lambda: None, pid=123),
                     "payload": {"id": 9}, "directory": Path("/test/child"),
                     "crypto": "beaconcrypt", "beaconcrypt_backend": backend,
                     "architecture": "amd64", "role": "p2p-1", "commands": ["pwd"]}
            with self.subTest(backend=backend):
                row["crypto_type"] = "beaconcrypt"
                self.assertIs(callback_for(client, agent), row)
                for wrong in ("Native", "WASM", "aes256_hmac"):
                    row["crypto_type"] = wrong
                    with self.assertRaisesRegex(RuntimeError, "selected cryptography"):
                        callback_for(client, agent)

    def test_backend_is_passed_separately_and_validated(self):
        with self.assertRaisesRegex(ValueError, "separately"):
            advertised_build_parameters({"beaconcrypt_backend": "wasm"})
        for backend in ("automatic", "Native", "WASM", ""):
            with self.subTest(backend=backend), self.assertRaisesRegex(ValueError, "backend must be native or wasm"):
                advertised_build_parameters({"mode": "default"}, backend)
        with self.assertRaisesRegex(ValueError, "backend must be native or wasm"):
            beaconcrypt_backend("automatic")

    def test_artifact_must_match_the_selected_backend(self):
        wasm, native = b"\x7fELF" + WASM_RUNTIME_MARKER + b"/api", b"\x7fELF libbeaconcrypt"
        verify_beaconcrypt_backend(wasm, "wasm")
        verify_beaconcrypt_backend(native, "native")
        for artifact, backend in ((native, "wasm"), (wasm, "native")):
            with self.subTest(backend=backend), self.assertRaisesRegex(RuntimeError, backend + " Beaconcrypt backend"):
                verify_beaconcrypt_backend(artifact, backend)

    def test_profile_overrides_select_both_cross_backend_directions(self):
        for default in ("native", "wasm"):
            args = SimpleNamespace(beaconcrypt_backend=default,
                                   egress_beaconcrypt_backend=None, p2p_beaconcrypt_backend=None)
            self.assertEqual(profile_beaconcrypt_backend(args, "http"), default)
            self.assertEqual(profile_beaconcrypt_backend(args, "tcp"), default)
            for egress, children in (("native", "wasm"), ("wasm", "native")):
                with self.subTest(default=default, egress=egress, children=children):
                    args.egress_beaconcrypt_backend = egress
                    args.p2p_beaconcrypt_backend = children
                    self.assertEqual(profile_beaconcrypt_backend(args, "http"), egress)
                    self.assertEqual(profile_beaconcrypt_backend(args, "tcp"), children)
        with self.assertRaisesRegex(ValueError, "backend must be native or wasm"):
            profile_beaconcrypt_backend(SimpleNamespace(beaconcrypt_backend="WASM",
                egress_beaconcrypt_backend=None, p2p_beaconcrypt_backend=None), "http")

    def test_cross_backend_filter_selects_one_beaconcrypt_cell_with_three_children(self):
        self.assertEqual(matrix_cases(3, cross_backend_only=True),
                         [("beaconcrypt", ["beaconcrypt", "beaconcrypt", "beaconcrypt"])])
        self.assertEqual(len(matrix_cases(3)), 9)
        self.assertEqual(len(matrix_cases(3, mixed_children=True)), 12)
        for count in (1, 2):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "requires --p2p-agents=3"):
                matrix_cases(count, cross_backend_only=True)
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            matrix_cases(3, mixed_children=True, cross_backend_only=True)


if __name__ == "__main__":
    unittest.main()
