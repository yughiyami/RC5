"""
Tests unitarios para el núcleo RC5.
Valida vectores conocidos + propiedades del algoritmo.
"""

import pytest
from ..core.rc5 import RC5


# ---------------------------------------------------------------------------
# Vectores de test — tomados del paper original de Rivest (1994) y RSA Labs
# Configuración: RC5-32/12/16
# ---------------------------------------------------------------------------

class TestRC5Core:

    def _make_rc5(self, key_hex: str, w: int = 32, r: int = 12) -> RC5:
        key = bytes.fromhex(key_hex)
        return RC5(w=w, r=r, b=len(key), key=key)

    # ------------------------------------------------------------------
    # Vector 1 — Rivest 1994, Apéndice A, Test Vector #1
    # key = 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 (16 bytes de ceros)
    # plaintext  = 00 00 00 00 00 00 00 00
    # ciphertext = 21A5DBEE154B8F6D
    # ------------------------------------------------------------------
    def test_vector_1_encrypt(self):
        key_hex = "00000000000000000000000000000000"
        plain   = bytes.fromhex("0000000000000000")
        expected = bytes.fromhex("21A5DBEE154B8F6D")
        rc5 = self._make_rc5(key_hex)
        assert rc5.encrypt_block(plain) == expected

    def test_vector_1_decrypt(self):
        key_hex  = "00000000000000000000000000000000"
        cipher   = bytes.fromhex("21A5DBEE154B8F6D")
        expected = bytes.fromhex("0000000000000000")
        rc5 = self._make_rc5(key_hex)
        assert rc5.decrypt_block(cipher) == expected

    # ------------------------------------------------------------------
    # Vector 2 — Rivest 1994, Test Vector #2
    # key = 91 5F 46 19 BE 41 B2 51 63 55 A5 01 10 A9 CE 91
    # plaintext  = 21A5DBEE154B8F6D
    # ciphertext = F7C013AC5B2B8952
    # ------------------------------------------------------------------
    def test_vector_2_encrypt(self):
        key_hex = "915F4619BE41B2516355A50110A9CE91"
        plain   = bytes.fromhex("21A5DBEE154B8F6D")
        expected = bytes.fromhex("F7C013AC5B2B8952")
        rc5 = self._make_rc5(key_hex)
        assert rc5.encrypt_block(plain) == expected

    def test_vector_2_decrypt(self):
        key_hex  = "915F4619BE41B2516355A50110A9CE91"
        cipher   = bytes.fromhex("F7C013AC5B2B8952")
        expected = bytes.fromhex("21A5DBEE154B8F6D")
        rc5 = self._make_rc5(key_hex)
        assert rc5.decrypt_block(cipher) == expected

    # ------------------------------------------------------------------
    # Vector 3 — Rivest 1994, Test Vector #3
    # key = 78 33 48 E7 5A EB 0F 2F D7 B1 69 BB 8D C1 67 87
    # plaintext  = F7C013AC5B2B8952
    # ciphertext = 2F42B3B70369FC92
    # ------------------------------------------------------------------
    def test_vector_3_encrypt(self):
        key_hex = "783348E75AEB0F2FD7B169BB8DC16787"
        plain   = bytes.fromhex("F7C013AC5B2B8952")
        expected = bytes.fromhex("2F42B3B70369FC92")
        rc5 = self._make_rc5(key_hex)
        assert rc5.encrypt_block(plain) == expected

    # ------------------------------------------------------------------
    # Propiedad: encrypt(decrypt(x)) == x  (para cualquier dato)
    # ------------------------------------------------------------------
    def test_round_trip_ecb(self):
        key = bytes(range(16))
        rc5 = RC5(w=32, r=12, b=16, key=key)
        plaintext = b"Hello, RC5 World! This is a test message with padding."
        assert rc5.decrypt_ecb(rc5.encrypt_ecb(plaintext)) == plaintext

    def test_round_trip_cbc(self):
        key = bytes(range(16))
        iv  = bytes(range(8))
        rc5 = RC5(w=32, r=12, b=16, key=key)
        plaintext = b"CBC mode test with multiple blocks and PKCS7 padding."
        cipher = rc5.encrypt_cbc(plaintext, iv)
        assert rc5.decrypt_cbc(cipher, iv) == plaintext

    # ------------------------------------------------------------------
    # Sensibilidad a la clave: un bit diferente → ciphertext completamente distinto
    # ------------------------------------------------------------------
    def test_key_sensitivity(self):
        plain = b"\x00" * 8
        key1  = bytes(16)
        key2  = b"\x01" + bytes(15)
        rc5_1 = RC5(w=32, r=12, b=16, key=key1)
        rc5_2 = RC5(w=32, r=12, b=16, key=key2)
        c1 = rc5_1.encrypt_block(plain)
        c2 = rc5_2.encrypt_block(plain)
        assert c1 != c2

    # ------------------------------------------------------------------
    # Sensibilidad al plaintext: un bit diferente → resultado diferente
    # ------------------------------------------------------------------
    def test_plaintext_sensitivity(self):
        key   = bytes(16)
        rc5   = RC5(w=32, r=12, b=16, key=key)
        plain1 = b"\x00" * 8
        plain2 = b"\x01" + b"\x00" * 7
        assert rc5.encrypt_block(plain1) != rc5.encrypt_block(plain2)

    # ------------------------------------------------------------------
    # Parámetros alternativos: RC5-16/12/8
    # ------------------------------------------------------------------
    def test_w16_round_trip(self):
        key = bytes(range(8))
        rc5 = RC5(w=16, r=12, b=8, key=key)
        plain = b"Hi!"
        assert rc5.decrypt_ecb(rc5.encrypt_ecb(plain)) == plain

    # ------------------------------------------------------------------
    # Parámetros alternativos: RC5-64/20/32
    # ------------------------------------------------------------------
    def test_w64_round_trip(self):
        key = bytes(range(32))
        rc5 = RC5(w=64, r=20, b=32, key=key)
        plain = b"This is a longer test for 64-bit word size RC5 cipher."
        assert rc5.decrypt_ecb(rc5.encrypt_ecb(plain)) == plain

    # ------------------------------------------------------------------
    # CBC: mismo plaintext con IV diferente produce ciphertext diferente
    # ------------------------------------------------------------------
    def test_cbc_iv_changes_output(self):
        key   = bytes(16)
        rc5   = RC5(w=32, r=12, b=16, key=key)
        plain = b"Same plaintext, different IV"
        iv1   = bytes(8)
        iv2   = b"\xFF" * 8
        c1    = rc5.encrypt_cbc(plain, iv1)
        c2    = rc5.encrypt_cbc(plain, iv2)
        assert c1 != c2

    # ------------------------------------------------------------------
    # Validaciones de entrada
    # ------------------------------------------------------------------
    def test_invalid_w_raises(self):
        with pytest.raises(ValueError, match="w debe ser"):
            RC5(w=48, r=12, b=16, key=bytes(16))

    def test_invalid_key_length_raises(self):
        with pytest.raises(ValueError, match="exactamente"):
            RC5(w=32, r=12, b=16, key=bytes(10))  # b=16 pero key de 10 bytes

    def test_wrong_block_size_raises(self):
        rc5 = RC5(w=32, r=12, b=16, key=bytes(16))
        with pytest.raises(ValueError, match="bloque"):
            rc5.encrypt_block(b"short")

    def test_pkcs7_padding_invalid_raises(self):
        rc5 = RC5(w=32, r=12, b=16, key=bytes(16))
        # Ciphertext válido pero con clave incorrecta → padding inválido
        cipher = rc5.encrypt_ecb(b"test")
        wrong_key = bytes([1] * 16)
        rc5_wrong = RC5(w=32, r=12, b=16, key=wrong_key)
        with pytest.raises(ValueError):
            rc5_wrong.decrypt_ecb(cipher)
