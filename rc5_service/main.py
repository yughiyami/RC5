"""
RC5 Web Service — punto de entrada.
Levanta un servidor FastAPI con documentación interactiva en /docs.

Uso:
    pip install fastapi uvicorn
    uvicorn rc5_service.main:app --reload
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os

from .api.router import router

app = FastAPI(
    title="RC5 Encryption Service",
    description="Servicio de encriptación RC5 — implementación pura",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)

# Ensure static directory exists
os.makedirs(os.path.join(os.path.dirname(__file__), "static"), exist_ok=True)

app.mount("/static", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")), name="static")

@app.get("/", tags=["UI"])
def serve_frontend():
    return FileResponse(os.path.join(os.path.dirname(__file__), "static", "index.html"))

@app.get("/api/health", tags=["Health"])
def health():
    return {
        "service": "RC5 Encryption API",
        "status": "running",
        "docs": "/docs",
        "algorithm_info": "/rc5/info",
    }
