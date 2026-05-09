"""
Modelos de entrada/salida para la API de RC5.
Todos los datos binarios viajan en Base64 para ser JSON-safe.
"""

from pydantic import BaseModel, Field, field_validator, model_validator
import base64
from typing import Literal, Optional


VALID_W = {16, 32, 64}
MODES   = {"ecb", "cbc"}


class EncryptRequest(BaseModel):
    plaintext: str = Field(
        ...,
        description="Texto plano en Base64",
        examples=["SGVsbG8gV29ybGQ="],
    )
    key: str = Field(
        ...,
        description="Clave en Base64 (b bytes, donde b = len(key_bytes))",
        examples=["c2VjcmV0a2V5MTIzNDU2Nzg="],
    )
    w: int = Field(32, description="Tamaño de palabra en bits (16, 32 o 64)", examples=[32])
    r: int = Field(12, description="Número de rondas (0–255)", ge=0, le=255, examples=[12])
    mode: Literal["ecb", "cbc"] = Field("cbc", description="Modo de operación")
    iv: Optional[str] = Field(
        None,
        description="Vector de inicialización en Base64 (solo CBC, debe tener 2*w/8 bytes)",
    )

    @field_validator("w")
    @classmethod
    def validate_w(cls, v: int) -> int:
        if v not in VALID_W:
            raise ValueError(f"w debe ser 16, 32 o 64. Recibido: {v}")
        return v

    @field_validator("plaintext", "key")
    @classmethod
    def must_be_valid_base64(cls, v: str, info) -> str:
        try:
            base64.b64decode(v, validate=True)
        except Exception:
            raise ValueError(f"'{info.field_name}' debe ser Base64 válido.")
        return v

    @field_validator("iv")
    @classmethod
    def validate_iv_base64(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        try:
            base64.b64decode(v, validate=True)
        except Exception:
            raise ValueError("'iv' debe ser Base64 válido.")
        return v

    @model_validator(mode="after")
    def check_cbc_iv(self) -> "EncryptRequest":
        if self.mode == "cbc" and self.iv is None:
            raise ValueError("CBC requiere un 'iv'. Podés generarlo con GET /rc5/generate-iv")
        return self


class DecryptRequest(BaseModel):
    ciphertext: str = Field(..., description="Texto cifrado en Base64")
    key: str = Field(..., description="Clave en Base64")
    w: int = Field(32, description="Tamaño de palabra en bits (16, 32 o 64)")
    r: int = Field(12, description="Número de rondas (0–255)", ge=0, le=255)
    mode: Literal["ecb", "cbc"] = Field("cbc", description="Modo de operación")
    iv: Optional[str] = Field(None, description="IV en Base64 (solo CBC)")

    @field_validator("w")
    @classmethod
    def validate_w(cls, v: int) -> int:
        if v not in VALID_W:
            raise ValueError(f"w debe ser 16, 32 o 64. Recibido: {v}")
        return v

    @field_validator("ciphertext", "key")
    @classmethod
    def must_be_valid_base64(cls, v: str, info) -> str:
        try:
            base64.b64decode(v, validate=True)
        except Exception:
            raise ValueError(f"'{info.field_name}' debe ser Base64 válido.")
        return v

    @model_validator(mode="after")
    def check_cbc_iv(self) -> "DecryptRequest":
        if self.mode == "cbc" and self.iv is None:
            raise ValueError("CBC requiere un 'iv'.")
        return self


class EncryptResponse(BaseModel):
    ciphertext: str = Field(..., description="Texto cifrado en Base64")
    mode: str
    w: int
    r: int
    block_size_bytes: int
    key_size_bytes: int


class DecryptResponse(BaseModel):
    plaintext: str = Field(..., description="Texto plano recuperado en Base64")
    mode: str
    w: int
    r: int


class IVResponse(BaseModel):
    iv: str = Field(..., description="IV aleatorio en Base64")
    size_bytes: int


class KeyResponse(BaseModel):
    key: str = Field(..., description="Clave aleatoria en Base64")
    size_bytes: int


class AlgorithmInfo(BaseModel):
    name: str
    full_name: str
    designer: str
    year: int
    type: str
    block_sizes_bits: list[int]
    supported_w: list[int]
    max_rounds: int
    max_key_bytes: int
    operations: list[str]
    modes_supported: list[str]
    strengths: list[str]
    weaknesses: list[str]
    recommended_config: dict
    applications: list[dict]
    references: list[dict]
