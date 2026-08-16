#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zautomatyzowane testy jednostkowe i integracyjne dla CipherMorph v2.0
"""

import os
import sys
import io
import shutil
import tempfile
import hashlib
import tarfile
import unittest

# Dodaj katalog główny do sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ciphermorph import (
    generate_secure_key,
    derive_polymorphic_keys,
    polymorphic_encrypt,
    polymorphic_decrypt,
    pack_target_to_archive,
    safe_extract_archive,
    encrypt_to_cm,
    decrypt_from_cm,
    CM_PREFIX,
    KEY_TOTAL_LENGTH,
    TRANSLATIONS,
    SALT_SIZE,
    NONCE_SIZE,
)

class TestCipherMorph(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="cm_test_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_key_generation(self):
        """Test generowania 64-znakowych kluczy CSPRNG."""
        keys = set()
        for _ in range(200):
            k = generate_secure_key()
            self.assertEqual(len(k), KEY_TOTAL_LENGTH)
            self.assertTrue(k.startswith(CM_PREFIX))
            self.assertNotIn(k, keys)
            keys.add(k)

    def test_kdf_and_polymorphic_modes(self):
        """Test deterministycznego wyprowadzania kluczy i wyboru trybu polimorficznego."""
        salt = os.urandom(SALT_SIZE)
        key = generate_secure_key()
        aes_k1, chacha_k1, mode1 = derive_polymorphic_keys(key, salt)
        aes_k2, chacha_k2, mode2 = derive_polymorphic_keys(key, salt)

        self.assertEqual(len(aes_k1), 32)
        self.assertEqual(len(chacha_k1), 32)
        self.assertIn(mode1, [0, 1, 2, 3])
        self.assertEqual(aes_k1, aes_k2)
        self.assertEqual(chacha_k1, chacha_k2)
        self.assertEqual(mode1, mode2)

        # Inna sól -> inne klucze
        salt2 = os.urandom(SALT_SIZE)
        aes_k3, chacha_k3, _ = derive_polymorphic_keys(key, salt2)
        self.assertNotEqual(aes_k1, aes_k3)

    def test_polymorphic_encryption_decryption_roundtrip(self):
        """Test szyfrowania i deszyfrowania danych we wszystkich trybach polimorficznych."""
        test_payloads = [
            b"Hello World! Tajna wiadomosc CipherMorph.",
            b"",  # Puste dane
            os.urandom(1024 * 128),  # 128 KB losowych danych
            "Zażółć gęślą jaźń - test polskich znaków UTF-8 1234567890 łąśżźćńóę".encode('utf-8')
        ]

        found_modes = set()
        for i in range(100):
            key = generate_secure_key()
            salt = os.urandom(SALT_SIZE)
            nonce1 = os.urandom(NONCE_SIZE)
            nonce2 = os.urandom(NONCE_SIZE)
            _, _, mode = derive_polymorphic_keys(key, salt)
            found_modes.add(mode)

            for payload in test_payloads:
                ciphertext = polymorphic_encrypt(payload, key, salt, nonce1, nonce2)
                self.assertNotEqual(ciphertext, payload)
                decrypted = polymorphic_decrypt(ciphertext, key, salt, nonce1, nonce2)
                self.assertEqual(decrypted, payload)

            if len(found_modes) == 4:
                break

        self.assertEqual(len(found_modes), 4, f"Przetestowane tryby: {found_modes}")

    def test_tamper_detection(self):
        """Test natychmiastowego wykrywania modyfikacji danych (integralność AEAD)."""
        key = generate_secure_key()
        salt = os.urandom(SALT_SIZE)
        nonce1 = os.urandom(NONCE_SIZE)
        nonce2 = os.urandom(NONCE_SIZE)
        data = b"Autentycznosc danych to priorytet w CipherMorph"

        ciphertext = polymorphic_encrypt(data, key, salt, nonce1, nonce2)

        # Modyfikacja pojedynczego bajtu
        corrupted = bytearray(ciphertext)
        corrupted[len(corrupted) // 2] ^= 0x55

        with self.assertRaises(Exception):
            polymorphic_decrypt(bytes(corrupted), key, salt, nonce1, nonce2)

    def test_wrong_key_rejection(self):
        """Test natychmiastowego odrzucenia błędnego klucza deszyfrującego."""
        key1 = generate_secure_key()
        key2 = generate_secure_key()
        salt = os.urandom(SALT_SIZE)
        nonce1 = os.urandom(NONCE_SIZE)
        nonce2 = os.urandom(NONCE_SIZE)
        data = b"Tajna wiadomosc testowa"

        ciphertext = polymorphic_encrypt(data, key1, salt, nonce1, nonce2)

        with self.assertRaises(Exception):
            polymorphic_decrypt(ciphertext, key2, salt, nonce1, nonce2)

    def test_encrypt_decrypt_single_file(self):
        """Test szyfrowania i deszyfrowania pojedynczego pliku."""
        src_file = os.path.join(self.test_dir, "document.txt")
        content = b"Poufna tresc pojedynczego pliku 1234567890."
        with open(src_file, "wb") as f:
            f.write(content)

        # Szyfrowanie
        cm_file, key = encrypt_to_cm(src_file)
        self.assertTrue(os.path.exists(cm_file))

        # Deszyfrowanie
        out_dir = os.path.join(self.test_dir, "restored_single")
        decrypt_from_cm(cm_file, key, output_dir=out_dir)

        restored_file = os.path.join(out_dir, "document.txt")
        self.assertTrue(os.path.exists(restored_file))
        with open(restored_file, "rb") as f:
            self.assertEqual(f.read(), content)

    def test_encrypt_decrypt_directory_tree(self):
        """Test szyfrowania i odtwarzania złożonej struktury katalogów."""
        src_dir = os.path.join(self.test_dir, "my_project")
        sub_dir1 = os.path.join(src_dir, "folder_a")
        sub_dir2 = os.path.join(src_dir, "folder_b", "nested_c")
        os.makedirs(sub_dir1, exist_ok=True)
        os.makedirs(sub_dir2, exist_ok=True)

        files_data = {
            os.path.join(src_dir, "root.txt"): b"Plik glowny z danymi",
            os.path.join(sub_dir1, "config.json"): b'{"key": "value", "active": true, "version": 2.0}',
            os.path.join(sub_dir2, "binarny.dat"): os.urandom(1024 * 64),
            os.path.join(sub_dir2, "pusty.txt"): b""
        }

        hashes_before = {}
        for fpath, data in files_data.items():
            with open(fpath, "wb") as f:
                f.write(data)
            hashes_before[os.path.relpath(fpath, src_dir)] = hashlib.sha256(data).hexdigest()

        # Szyfrowanie folderu
        cm_file, key = encrypt_to_cm(src_dir)
        self.assertTrue(os.path.exists(cm_file))

        # Deszyfrowanie
        out_dir = os.path.join(self.test_dir, "restored_project")
        decrypt_from_cm(cm_file, key, output_dir=out_dir)

        restored_root = os.path.join(out_dir, "my_project")
        self.assertTrue(os.path.exists(restored_root))

        for rel_path, orig_hash in hashes_before.items():
            restored_path = os.path.join(restored_root, rel_path)
            self.assertTrue(os.path.exists(restored_path), f"Brak odzyskanego pliku: {rel_path}")
            with open(restored_path, "rb") as f:
                restored_hash = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(restored_hash, orig_hash, f"Niezgodnosc SHA-256 dla: {rel_path}")

    def test_path_traversal_zip_slip_protection(self):
        """Test zabezpieczenia przed atakiem Zip Slip / Path Traversal."""
        # Utwórz złośliwe archiwum zawierające ścieżkę ../outside.txt
        malicious_buf = io.BytesIO()
        with tarfile.open(fileobj=malicious_buf, mode="w:gz") as tar:
            data = b"EVIL DATA"
            ti = tarfile.TarInfo(name="../../outside_target.txt")
            ti.size = len(data)
            tar.addfile(ti, io.BytesIO(data))
            
            # Prawidłowy plik
            ti_valid = tarfile.TarInfo(name="safe.txt")
            ti_valid.size = len(data)
            tar.addfile(ti_valid, io.BytesIO(data))

        target_dir = os.path.join(self.test_dir, "sandbox_target")
        outside_file = os.path.join(self.test_dir, "outside_target.txt")

        extracted_count = safe_extract_archive(malicious_buf.getvalue(), target_dir)
        
        # Złośliwy plik nie może istnieć poza target_dir
        self.assertFalse(os.path.exists(outside_file), "Podatnosc Path Traversal wykryta!")
        self.assertTrue(os.path.exists(os.path.join(target_dir, "safe.txt")))
        self.assertEqual(extracted_count, 1)

    def test_i18n_completeness(self):
        """Test kompletnosci slownikow tlumaczen PL i EN."""
        pl_keys = set(TRANSLATIONS['pl'].keys())
        en_keys = set(TRANSLATIONS['en'].keys())
        self.assertEqual(pl_keys, en_keys, f"Rozbieznosc kluczy i18n: {pl_keys ^ en_keys}")

if __name__ == '__main__':
    unittest.main(verbosity=2)
