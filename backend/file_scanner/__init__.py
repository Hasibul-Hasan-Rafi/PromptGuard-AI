"""Universal File Security & Indirect Prompt Injection Scanner Package.

Module: backend/file_scanner/__init__.py
"""

from __future__ import annotations

from backend.file_scanner.analyzer import (
    ChunkTimelineItem,
    FileScanReport,
    FileSecurityAnalyzer,
    ScanHistoryBuffer,
    VectorScores,
    get_scan_history_buffer,
)
from backend.file_scanner.extractors import (
    MAX_FILE_SIZE_BYTES,
    MAX_UNCOMPRESSED_ZIP_BYTES,
    MAX_ZIP_ENTRIES,
    ExtractedChunk,
    ExtractedDocument,
    StructuralFinding,
    UniversalFileExtractor,
)
from backend.file_scanner.routes import router as file_scanner_router

__all__ = [
    "MAX_FILE_SIZE_BYTES",
    "MAX_UNCOMPRESSED_ZIP_BYTES",
    "MAX_ZIP_ENTRIES",
    "ChunkTimelineItem",
    "ExtractedChunk",
    "ExtractedDocument",
    "FileScanReport",
    "FileSecurityAnalyzer",
    "ScanHistoryBuffer",
    "StructuralFinding",
    "UniversalFileExtractor",
    "VectorScores",
    "file_scanner_router",
    "get_scan_history_buffer",
]
