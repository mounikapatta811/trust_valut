from __future__ import annotations

import json
import socket
import struct
from pathlib import Path

import httpx
from fastapi import HTTPException, status

from app.config import settings

# Standard EICAR antivirus test signature (harmless string recognized by AV engines)
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

EXECUTABLE_MAGIC_PREFIXES = (
    b"MZ",              # Windows PE/DLL/EXE
    b"\x7fELF",         # Linux ELF
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",  # Mach-O / Java class
    b"MSCF",            # CAB installer
)

BLOCKED_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".msi", ".scr", ".pif",
    ".com", ".cpl", ".jar", ".ps1", ".vbs", ".vbe", ".wsf", ".wsh", ".hta",
    ".lnk", ".php", ".jsp", ".asp", ".aspx", ".cgi", ".reg", ".app",
}

ALLOWED_EXTENSION_MIMES: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".gif": {"image/gif"},
    ".webp": {"image/webp"},
    ".txt": {"text/plain", "application/octet-stream"},
    ".md": {"text/markdown", "text/plain", "application/octet-stream"},
    ".csv": {"text/csv", "text/plain", "application/vnd.ms-excel", "application/octet-stream"},
    ".json": {"application/json", "text/json", "text/plain", "application/octet-stream"},
    ".log": {"text/plain", "application/octet-stream"},
    ".yaml": {"application/yaml", "application/x-yaml", "text/yaml", "text/plain", "application/octet-stream"},
    ".yml": {"application/yaml", "application/x-yaml", "text/yaml", "text/plain", "application/octet-stream"},
    ".xml": {"application/xml", "text/xml", "text/plain", "application/octet-stream"},
    ".html": {"text/html", "text/plain"},
    ".htm": {"text/html", "text/plain"},
    ".xhtml": {"application/xhtml+xml", "text/html", "text/plain"},
    ".svg": {"image/svg+xml", "text/xml", "text/plain"},
    ".rtf": {"application/rtf", "text/rtf", "text/plain"},
    ".zip": {"application/zip", "application/x-zip-compressed"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip"},
    ".xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/zip"},
    ".pptx": {"application/vnd.openxmlformats-officedocument.presentationml.presentation", "application/zip"},
    ".odt": {"application/vnd.oasis.opendocument.text", "application/zip"},
    ".ods": {"application/vnd.oasis.opendocument.spreadsheet", "application/zip"},
    ".odp": {"application/vnd.oasis.opendocument.presentation", "application/zip"},
    ".doc": {"application/msword", "application/x-ole-storage"},
    ".xls": {"application/vnd.ms-excel", "application/x-ole-storage"},
    ".ppt": {"application/vnd.ms-powerpoint", "application/x-ole-storage"},
}

TEXT_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".log", ".yaml", ".yml", ".xml", ".html", ".htm", ".xhtml", ".svg", ".rtf",
}


def validate_extension_and_mime(filename: str, declared_content_type: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext in BLOCKED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File type '{ext}' is blocked for security reasons",
        )
    if ext not in ALLOWED_EXTENSION_MIMES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or '(none)'}'. Allowed: documents, images, text, and archives.",
        )

    clean_mime = (declared_content_type or "application/octet-stream").split(";")[0].strip().lower()
    allowed_mimes = ALLOWED_EXTENSION_MIMES[ext]
    if clean_mime != "application/octet-stream" and clean_mime not in allowed_mimes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"MIME type '{clean_mime}' does not match file extension '{ext}'",
        )
    return ext


def verify_file_signature(ext: str, header_bytes: bytes, full_bytes: bytes | None = None) -> None:
    """Verify magic bytes / structural signature to prevent extension spoofing and binary smuggling."""
    for magic in EXECUTABLE_MAGIC_PREFIXES:
        if header_bytes.startswith(magic):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Executable binary signatures are not permitted",
            )

    if ext == ".pdf":
        if not header_bytes.startswith(b"%PDF-"):
            raise HTTPException(status_code=400, detail="Invalid PDF file signature")
    elif ext == ".png":
        if not header_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=400, detail="Invalid PNG file signature")
    elif ext in (".jpg", ".jpeg"):
        if not header_bytes.startswith(b"\xff\xd8\xff"):
            raise HTTPException(status_code=400, detail="Invalid JPEG file signature")
    elif ext == ".gif":
        if not (header_bytes.startswith(b"GIF87a") or header_bytes.startswith(b"GIF89a")):
            raise HTTPException(status_code=400, detail="Invalid GIF file signature")
    elif ext == ".webp":
        if not (len(header_bytes) >= 12 and header_bytes[:4] == b"RIFF" and header_bytes[8:12] == b"WEBP"):
            raise HTTPException(status_code=400, detail="Invalid WebP file signature")
    elif ext in (".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"):
        if not (header_bytes.startswith(b"PK\x03\x04") or header_bytes.startswith(b"PK\x05\x06")):
            raise HTTPException(status_code=400, detail=f"Invalid archive/office signature for '{ext}'")
    elif ext in (".doc", ".xls", ".ppt"):
        if not header_bytes.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            raise HTTPException(status_code=400, detail=f"Invalid legacy Office signature for '{ext}'")
    elif ext == ".rtf":
        if not header_bytes.lstrip().startswith(b"{\\rtf"):
            raise HTTPException(status_code=400, detail="Invalid RTF file signature")
    elif ext in TEXT_EXTENSIONS:
        sample = full_bytes if full_bytes is not None else header_bytes
        if b"\x00" in sample:
            raise HTTPException(status_code=400, detail=f"Binary null bytes are not allowed in '{ext}' text files")
        if ext == ".json" and full_bytes is not None:
            try:
                json.loads(full_bytes.decode("utf-8"))
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc


def scan_for_malware(data: bytes, *, sha256_digest: str, filename: str) -> None:
    """Run configurable malware check ('builtin' | 'clamav' | 'webhook' | 'disabled')."""
    mode = settings.malware_scanner_mode.strip().lower()
    if mode == "disabled":
        return

    # Always check standard EICAR test pattern when scanner is active
    if EICAR_SIGNATURE in data:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Upload rejected: malware signature detected (EICAR)",
        )

    if mode == "clamav" and settings.clamav_host:
        _scan_with_clamav(data)
    elif mode == "webhook" and settings.malware_scanner_url:
        _scan_with_webhook(data, sha256_digest=sha256_digest, filename=filename)


def _scan_with_clamav(data: bytes) -> None:
    try:
        with socket.create_connection((settings.clamav_host, settings.clamav_port), timeout=10) as sock:
            sock.sendall(b"zINSTREAM\0")
            view = memoryview(data)
            for offset in range(0, len(data), 65536):
                chunk = view[offset : offset + 65536]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk.tobytes())
            sock.sendall(struct.pack("!I", 0))
            reply = sock.recv(4096).decode("utf-8", errors="replace").strip()
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Configured ClamAV malware scanner is unreachable") from exc

    if "FOUND" in reply:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Upload rejected: malware detected by ClamAV",
        )


def _scan_with_webhook(data: bytes, *, sha256_digest: str, filename: str) -> None:
    try:
        resp = httpx.post(
            settings.malware_scanner_url,
            files={"file": (filename, data, "application/octet-stream")},
            data={"sha256": sha256_digest},
            timeout=10.0,
        )
        resp.raise_for_status()
        verdict = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Configured malware scanner service failed") from exc

    if verdict.get("infected") or verdict.get("clean") is False:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Upload rejected: malware detected by security scanner",
        )
