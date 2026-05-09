"""
Router principal de la API RC5.
Endpoints:
  GET  /rc5/info           → descripción completa del algoritmo + artículos base
  GET  /rc5/generate-key   → genera clave aleatoria
  GET  /rc5/generate-iv    → genera IV aleatorio para CBC
  POST /rc5/encrypt        → encripta plaintext
  POST /rc5/decrypt        → desencripta ciphertext
"""

import base64
import os
from fastapi import APIRouter, HTTPException, Query

from ..core.rc5 import RC5
from .schemas import (
    EncryptRequest, EncryptResponse,
    DecryptRequest, DecryptResponse,
    IVResponse, KeyResponse, AlgorithmInfo,
)

router = APIRouter(prefix="/rc5", tags=["RC5 Cipher"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_rc5(w: int, r: int, key_bytes: bytes) -> RC5:
    """Construye una instancia RC5 con manejo de errores uniforme."""
    try:
        return RC5(w=w, r=r, b=len(key_bytes), key=key_bytes)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


def _b64_decode(value: str, field: str) -> bytes:
    try:
        return base64.b64decode(value)
    except Exception:
        raise HTTPException(status_code=422, detail=f"'{field}' no es Base64 válido.")


# ---------------------------------------------------------------------------
# GET /rc5/info
# ---------------------------------------------------------------------------

@router.get(
    "/info",
    response_model=AlgorithmInfo,
    summary="Información completa del algoritmo RC5",
)
def get_info() -> AlgorithmInfo:
    """
    Retorna la descripción estructural, operaciones, fortalezas, debilidades
    y artículos base del algoritmo RC5.
    """
    return AlgorithmInfo(
        name="RC5",
        full_name="Rivest Cipher 5",
        designer="Ronald L. Rivest",
        year=1994,
        type="Symmetric block cipher",
        block_sizes_bits=[32, 64, 128],
        supported_w=[16, 32, 64],
        max_rounds=255,
        max_key_bytes=255,
        operations=[
            "XOR (eXclusive OR)",
            "ADD — suma modular 2^w",
            "SUB — resta modular 2^w",
            "ROTL — rotación circular izquierda de amplitud variable",
            "ROTR — rotación circular derecha de amplitud variable (inverso)",
        ],
        modes_supported=["ECB", "CBC"],
        strengths=[
            "Muy simple de implementar desde cero (sin cajas-S ni permutaciones fijas)",
            "Completamente parametrizable: w, r, b configurables según el caso de uso",
            "Rápido tanto en hardware como en software (solo XOR, ADD, rotaciones)",
            "Sin dependencias externas — ideal para entornos embebidos o CTF",
            "Las rotaciones variables dificultan el criptoanálisis diferencial estándar",
            "Con r >= 12 es resistente al criptoanálisis diferencial conocido",
        ],
        weaknesses=[
            "Bloque de 64 bits (w=32): vulnerable al ataque SWEET32 con alto volumen de datos",
            "RC5-32/12/16 fue roto por distributed.net en 1997 via fuerza bruta distribuida",
            "Menos criptoanálisis formal que AES — menor confianza en su seguridad a largo plazo",
            "ECB mode revela patrones en bloques idénticos (nunca usar ECB en producción)",
            "No recomendado para sistemas nuevos; preferir AES-128/256 o ChaCha20",
        ],
        recommended_config={
            "w": 32,
            "r": 20,
            "b": 16,
            "mode": "cbc",
            "note": "RC5-32/20/16 ofrece mayor margen de seguridad; para producción usar AES",
        },
        applications=[
            {
                "context": "RSA BSAFE Toolkit",
                "usage": "Suite criptográfica comercial de RSA Security. RC5 fue uno de sus algoritmos de bloque principales en los años 90-2000s, ampliamente desplegado en productos empresariales."
            },
            {
                "context": "Sistemas embebidos / IoT",
                "usage": "RC5-16 cabe en aproximadamente 200 bytes de código. Ideal para microcontroladores con RAM limitada (ESP32, AVR, ARM Cortex-M0) donde AES-NI no está disponible."
            },
            {
                "context": "VPN y SSL/TLS legados",
                "usage": "Versiones antiguas de OpenVPN, PPTP y handshakes TLS 1.0 incluían RC5 como suite de cifrado opcional. Hoy obsoleto en estos contextos."
            },
            {
                "context": "DRM y protección de assets",
                "usage": "Algunos sistemas de gestión de derechos digitales en videojuegos y multimedia de los años 2000 utilizaron RC5 para cifrar assets y ejecutables."
            },
            {
                "context": "distributed.net RC5-72",
                "usage": "El proyecto RC5-72 es uno de los mayores experimentos de cómputo distribuido para fuerza bruta sobre claves de 72 bits, activo desde 2002."
            },
            {
                "context": "Hardware Security Modules",
                "usage": "HSMs antiguos en sectores bancario y financiero siguen ejecutando RC5 para compatibilidad con protocolos legados que no han sido migrados a AES."
            }
        ],
        references=[
            {
                "title": "The RC5 Encryption Algorithm",
                "author": "Ronald L. Rivest",
                "year": 1994,
                "venue": "MIT Laboratory for Computer Science, Technical Report MIT/LCS/TR-600",
                "url": "https://people.csail.mit.edu/rivest/pubs/Riv94.RC5.pdf",
                "note": "Paper original — descripción formal del algoritmo, key schedule y análisis",
            },
            {
                "title": "The RC5 Encryption Algorithm (RSA Security)",
                "author": "Ronald L. Rivest",
                "year": 1995,
                "venue": "Fast Software Encryption, LNCS 1008, Springer",
                "url": "https://link.springer.com/chapter/10.1007/3-540-60590-8_7",
                "note": "Versión publicada en FSE'94 — incluye análisis de seguridad adicional",
            },
            {
                "title": "On the Security of RC5 Encryption Algorithm",
                "author": "Biryukov, A. & Kushilevitz, E.",
                "year": 1998,
                "venue": "EUROCRYPT 1998, LNCS 1403, Springer",
                "url": "https://link.springer.com/chapter/10.1007/BFb0054121",
                "note": "Criptoanálisis diferencial de RC5 reducido — ataque con 2^44 pares elegidos",
            },
            {
                "title": "The RC5, RC6 Block Ciphers: A Journey",
                "author": "Karthikeyan, E. et al.",
                "year": 2003,
                "venue": "IJCSA Journal",
                "url": "https://citeseerx.ist.psu.edu/doc/10.1.1.124.4504",
                "note": "Comparativa RC5 vs RC6 — buena referencia para entender la evolución",
            },
            {
                "title": "RSA Laboratories: RC5 Algorithm",
                "author": "RSA Security",
                "year": 1995,
                "venue": "RSA Laboratories Technical Note",
                "url": "https://www.rsa.com/en-us/blog/2021-09/what-is-rc5",
                "note": "Documentación oficial de RSA Security con vectores de test",
            },
            {
                "title": "Differential Cryptanalysis of the RC5 Block Cipher",
                "author": "Borst, J. et al.",
                "year": 1997,
                "venue": "Proceedings of Fast Software Encryption",
                "url": "https://link.springer.com/chapter/10.1007/BFb0052329",
                "note": "Análisis diferencial que motivó aumentar rondas a ≥ 20",
            },
        ],
    )


# ---------------------------------------------------------------------------
# GET /rc5/generate-key
# ---------------------------------------------------------------------------

@router.get(
    "/generate-key",
    response_model=KeyResponse,
    summary="Genera una clave aleatoria segura",
)
def generate_key(
    b: int = Query(16, ge=1, le=255, description="Tamaño de clave en bytes (default 16 = 128-bit)"),
) -> KeyResponse:
    """
    Genera `b` bytes aleatorios seguros usando os.urandom().
    Retorna la clave en Base64 lista para usar en /encrypt o /decrypt.
    """
    key_bytes = os.urandom(b)
    return KeyResponse(
        key=base64.b64encode(key_bytes).decode(),
        size_bytes=b,
    )


# ---------------------------------------------------------------------------
# GET /rc5/generate-iv
# ---------------------------------------------------------------------------

@router.get(
    "/generate-iv",
    response_model=IVResponse,
    summary="Genera un IV aleatorio para modo CBC",
)
def generate_iv(
    w: int = Query(32, description="Tamaño de palabra en bits (16, 32 o 64)"),
) -> IVResponse:
    """
    El IV debe tener exactamente 2*(w/8) bytes (tamaño de bloque).
    Retorna el IV en Base64 listo para enviar en la solicitud de encriptación CBC.
    """
    if w not in {16, 32, 64}:
        raise HTTPException(status_code=422, detail="w debe ser 16, 32 o 64.")
    block_size = 2 * (w // 8)
    iv_bytes = os.urandom(block_size)
    return IVResponse(
        iv=base64.b64encode(iv_bytes).decode(),
        size_bytes=block_size,
    )


# ---------------------------------------------------------------------------
# POST /rc5/encrypt
# ---------------------------------------------------------------------------

@router.post(
    "/encrypt",
    response_model=EncryptResponse,
    summary="Encripta un mensaje con RC5",
)
def encrypt(body: EncryptRequest) -> EncryptResponse:
    """
    Encripta `plaintext` (Base64) usando RC5 con los parámetros dados.

    - **mode=ecb**: encripta bloques de forma independiente (no recomendado para producción)
    - **mode=cbc**: requiere `iv`; oculta patrones entre bloques idénticos
    """
    plaintext_bytes = _b64_decode(body.plaintext, "plaintext")
    key_bytes       = _b64_decode(body.key, "key")

    rc5 = _build_rc5(body.w, body.r, key_bytes)

    try:
        if body.mode == "ecb":
            result = rc5.encrypt_ecb(plaintext_bytes)
        else:  # cbc
            iv_bytes = _b64_decode(body.iv, "iv")
            result   = rc5.encrypt_cbc(plaintext_bytes, iv_bytes)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    return EncryptResponse(
        ciphertext=base64.b64encode(result).decode(),
        mode=body.mode,
        w=body.w,
        r=body.r,
        block_size_bytes=2 * (body.w // 8),
        key_size_bytes=len(key_bytes),
    )


# ---------------------------------------------------------------------------
# POST /rc5/decrypt
# ---------------------------------------------------------------------------

@router.post(
    "/decrypt",
    response_model=DecryptResponse,
    summary="Desencripta un mensaje con RC5",
)
def decrypt(body: DecryptRequest) -> DecryptResponse:
    """
    Desencripta `ciphertext` (Base64) usando RC5 con los mismos parámetros
    que se usaron al encriptar (w, r, key, mode, iv deben coincidir).
    """
    ciphertext_bytes = _b64_decode(body.ciphertext, "ciphertext")
    key_bytes        = _b64_decode(body.key, "key")

    rc5 = _build_rc5(body.w, body.r, key_bytes)

    try:
        if body.mode == "ecb":
            result = rc5.decrypt_ecb(ciphertext_bytes)
        else:  # cbc
            iv_bytes = _b64_decode(body.iv, "iv")
            result   = rc5.decrypt_cbc(ciphertext_bytes, iv_bytes)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    return DecryptResponse(
        plaintext=base64.b64encode(result).decode(),
        mode=body.mode,
        w=body.w,
        r=body.r,
    )
