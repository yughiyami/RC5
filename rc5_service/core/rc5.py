"""
RC5 Block Cipher — Pure Python implementation (sin librerías externas)
Referencia: Rivest, R. (1994). "The RC5 Encryption Algorithm". MIT Lab for CS.

Configuración estándar: RC5-32/12/16
  w = 32   → word size en bits (bloque = 2w = 64 bits)
  r = 12   → rondas
  b = 16   → bytes de clave (128-bit key)
"""

import struct
from typing import Tuple


# ---------------------------------------------------------------------------
# Constantes mágicas derivadas de e (Euler) y φ (golden ratio)
# Para w=16: P=0xB7E1, Q=0x9E37
# Para w=32: P=0xB7E15163, Q=0x9E3779B9
# Para w=64: P=0xB7E151628AED2A6B, Q=0x9E3779B97F4A7C15
# ---------------------------------------------------------------------------
MAGIC = {
    16: (0xB7E1, 0x9E37),
    32: (0xB7E15163, 0x9E3779B9),
    64: (0xB7E151628AED2A6B, 0x9E3779B97F4A7C15),
}


class RC5:
    """
    Implementación de RC5-w/r/b parametrizable.

    Parámetros
    ----------
    w : int
        Tamaño de palabra en bits. Soportado: 16, 32, 64.
        El bloque tiene tamaño 2*w bits.
    r : int
        Número de rondas (0–255). Recomendado ≥ 12.
    b : int
        Tamaño de clave en bytes (0–255).
    key : bytes
        Clave de exactamente `b` bytes.
    """

    def __init__(self, w: int, r: int, b: int, key: bytes) -> None:
        if w not in MAGIC:
            raise ValueError(f"w debe ser 16, 32 o 64. Recibido: {w}")
        if not (0 <= r <= 255):
            raise ValueError(f"r debe estar en [0, 255]. Recibido: {r}")
        if not (0 <= b <= 255):
            raise ValueError(f"b debe estar en [0, 255]. Recibido: {b}")
        if len(key) != b:
            raise ValueError(f"La clave debe tener exactamente {b} bytes.")

        self.w = w
        self.r = r
        self.b = b
        self.key = key

        self.W  = w                        # bits por palabra
        self.mod = 1 << w                  # 2^w  (módulo aritmético)
        self.mask = self.mod - 1           # máscara de bits
        self.u = w // 8                    # bytes por palabra
        self.P, self.Q = MAGIC[w]

        # Tabla de subclaves: S[0..2(r+1)-1]
        self.S: list[int] = []
        self._expand_key()

    # ------------------------------------------------------------------
    # Operaciones primitivas
    # ------------------------------------------------------------------

    def _rotl(self, x: int, n: int) -> int:
        """Rotación circular a la izquierda de x por n bits (mod w)."""
        n = n % self.W
        return ((x << n) | (x >> (self.W - n))) & self.mask

    def _rotr(self, x: int, n: int) -> int:
        """Rotación circular a la derecha de x por n bits (mod w)."""
        n = n % self.W
        return ((x >> n) | (x << (self.W - n))) & self.mask

    def _add(self, a: int, b: int) -> int:
        """Suma modular 2^w."""
        return (a + b) & self.mask

    def _sub(self, a: int, b: int) -> int:
        """Resta modular 2^w."""
        return (a - b) & self.mask

    def _expand_key(self) -> None:

        w, u, P, Q = self.W, self.u, self.P, self.Q
        mask = self.mask

        # Paso 1: clave → array L
        # c = ceil(b / u)  palabras necesarias
        c = max(1, (self.b + u - 1) // u)
        L = [0] * c
        for i in range(self.b - 1, -1, -1):
            L[i // u] = self._add(self._rotl(L[i // u], 8), self.key[i])

        # Paso 2: inicializar tabla S
        t = 2 * (self.r + 1)          # número de subclaves
        S = [0] * t
        S[0] = P
        for i in range(1, t):
            S[i] = self._add(S[i - 1], Q)

        # Paso 3: mezcla
        A = B = i = j = 0
        iterations = 3 * max(t, c)
        for _ in range(iterations):
            S[i] = self._rotl(self._add(self._add(S[i], A), B), 3)
            A = S[i]
            i = (i + 1) % t

            L[j] = self._rotl(self._add(self._add(L[j], A), B), self._add(A, B))
            B = L[j]
            j = (j + 1) % c

        self.S = S

    # ------------------------------------------------------------------
    # Serialización de palabras ↔ bytes (little-endian)
    # ------------------------------------------------------------------

    def _words_from_block(self, block: bytes) -> Tuple[int, int]:
        """Divide un bloque de 2*u bytes en dos palabras A, B (little-endian)."""
        fmt = {16: "<HH", 32: "<II", 64: "<QQ"}[self.W]
        A, B = struct.unpack(fmt, block)
        return A, B

    def _words_to_block(self, A: int, B: int) -> bytes:
        """Une dos palabras A, B en un bloque de bytes (little-endian)."""
        fmt = {16: "<HH", 32: "<II", 64: "<QQ"}[self.W]
        return struct.pack(fmt, A & self.mask, B & self.mask)

    # ------------------------------------------------------------------
    # Encriptación / Desencriptación de un bloque
    # ------------------------------------------------------------------

    def encrypt_block(self, plaintext: bytes) -> bytes:

        block_size = 2 * self.u
        if len(plaintext) != block_size:
            raise ValueError(f"El bloque debe tener {block_size} bytes.")

        A, B = self._words_from_block(plaintext)

        A = self._add(A, self.S[0])
        B = self._add(B, self.S[1])

        for i in range(1, self.r + 1):
            A = self._add(self._rotl(A ^ B, B), self.S[2 * i])
            B = self._add(self._rotl(B ^ A, A), self.S[2 * i + 1])

        return self._words_to_block(A, B)

    def decrypt_block(self, ciphertext: bytes) -> bytes:
 
        block_size = 2 * self.u
        if len(ciphertext) != block_size:
            raise ValueError(f"El bloque debe tener {block_size} bytes.")

        A, B = self._words_from_block(ciphertext)

        for i in range(self.r, 0, -1):
            B = self._rotr(self._sub(B, self.S[2 * i + 1]), A) ^ A
            A = self._rotr(self._sub(A, self.S[2 * i]), B) ^ B

        B = self._sub(B, self.S[1])
        A = self._sub(A, self.S[0])

        return self._words_to_block(A, B)

    def _pkcs7_pad(self, data: bytes) -> bytes:
        """Aplica PKCS#7 padding para alinear al tamaño de bloque."""
        block_size = 2 * self.u
        pad_len = block_size - (len(data) % block_size)
        return data + bytes([pad_len] * pad_len)

    def _pkcs7_unpad(self, data: bytes) -> bytes:
        """Remueve PKCS#7 padding y valida integridad."""
        if not data:
            raise ValueError("Datos vacíos al remover padding.")
        pad_len = data[-1]
        block_size = 2 * self.u
        if pad_len == 0 or pad_len > block_size:
            raise ValueError(f"Padding inválido: {pad_len}")
        if data[-pad_len:] != bytes([pad_len] * pad_len):
            raise ValueError("Bytes de padding inconsistentes (posible corrupción o clave incorrecta).")
        return data[:-pad_len]

    def encrypt_ecb(self, plaintext: bytes) -> bytes:
        """ECB: cada bloque se encripta de forma independiente."""
        padded = self._pkcs7_pad(plaintext)
        block_size = 2 * self.u
        result = bytearray()
        for i in range(0, len(padded), block_size):
            result += self.encrypt_block(padded[i:i + block_size])
        return bytes(result)

    def decrypt_ecb(self, ciphertext: bytes) -> bytes:
        block_size = 2 * self.u
        if len(ciphertext) % block_size != 0:
            raise ValueError("El ciphertext no está alineado al tamaño de bloque.")
        result = bytearray()
        for i in range(0, len(ciphertext), block_size):
            result += self.decrypt_block(ciphertext[i:i + block_size])
        return self._pkcs7_unpad(bytes(result))

    def encrypt_cbc(self, plaintext: bytes, iv: bytes) -> bytes:

        block_size = 2 * self.u
        if len(iv) != block_size:
            raise ValueError(f"IV debe tener {block_size} bytes.")
        padded = self._pkcs7_pad(plaintext)
        prev = iv
        result = bytearray()
        for i in range(0, len(padded), block_size):
            block = bytes(a ^ b for a, b in zip(padded[i:i + block_size], prev))
            encrypted = self.encrypt_block(block)
            result += encrypted
            prev = encrypted
        return bytes(result)

    def decrypt_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:

        block_size = 2 * self.u
        if len(iv) != block_size:
            raise ValueError(f"IV debe tener {block_size} bytes.")
        if len(ciphertext) % block_size != 0:
            raise ValueError("El ciphertext no está alineado al tamaño de bloque.")
        prev = iv
        result = bytearray()
        for i in range(0, len(ciphertext), block_size):
            block = ciphertext[i:i + block_size]
            decrypted = self.decrypt_block(block)
            result += bytes(a ^ b for a, b in zip(decrypted, prev))
            prev = block
        return self._pkcs7_unpad(bytes(result))
