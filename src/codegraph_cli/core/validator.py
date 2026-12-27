"""Strict validation ensuring web inputs are genuine software projects.

Rejects photos, videos, audio dumps, camera RAW files, executables, document-only
folders, disguised binary files renamed as source code, empty folders, Zip Slip
archives, and zip bombs before the graph engine ever touches the directory.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field

from codegraph_cli.core.exceptions import ProjectValidationError

# Directories ignored during inspection and extraction (VCS, caches, deps, OS junk).
IGNORED_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "env",
        ".tox",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".next",
        ".nuxt",
        ".svelte-kit",
        "dist",
        "build",
        "out",
        "target",
        ".gradle",
        ".idea",
        ".vscode",
        "__MACOSX",
        "graphify-out",
        "coverage",
        ".cache",
        ".parcel-cache",
    }
)

IGNORED_FILE_NAMES = frozenset(
    {
        ".ds_store",
        "thumbs.db",
        "desktop.ini",
        ".gitkeep",
    }
)

# Forbidden media / non-project extensions.
VIDEO_EXTENSIONS = frozenset(
    {
        ".mp4",
        ".mov",
        ".avi",
        ".mkv",
        ".webm",
        ".flv",
        ".wmv",
        ".m4v",
        ".3gp",
        ".3g2",
        ".mpg",
        ".mpeg",
        ".ogv",
        ".vob",
        ".mts",
        ".m2ts",
        ".asf",
        ".rm",
        ".rmvb",
    }
)

PHOTO_EXTENSIONS = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".jpe",
        ".jfif",
        ".webp",
        ".bmp",
        ".heic",
        ".heif",
        ".avif",
        ".tif",
        ".tiff",
        ".raw",
        ".cr2",
        ".cr3",
        ".nef",
        ".arw",
        ".dng",
        ".orf",
        ".rw2",
        ".psd",
        ".ai",
        ".xcf",
    }
)

RASTER_ASSET_EXTENSIONS = frozenset({".png", ".gif"})
SMALL_ICON_EXTENSIONS = frozenset({".svg", ".ico"})

AUDIO_EXTENSIONS = frozenset(
    {
        ".mp3",
        ".wav",
        ".flac",
        ".aac",
        ".m4a",
        ".ogg",
        ".oga",
        ".opus",
        ".wma",
        ".aiff",
        ".amr",
    }
)

EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".msi",
        ".dmg",
        ".apk",
        ".ipa",
        ".iso",
        ".deb",
        ".rpm",
        ".appimage",
        ".sys",
        ".com",
    }
)

DOCUMENT_EXTENSIONS = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".ppt",
        ".pptx",
        ".xls",
        ".xlsx",
        ".odt",
        ".ods",
        ".odp",
        ".rtf",
    }
)

NESTED_ARCHIVE_EXTENSIONS = frozenset(
    {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".tgz"}
)

# Real source code extensions recognized as project code.
CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".pyx",
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".tsx",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".groovy",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".cxx",
        ".hpp",
        ".hh",
        ".hxx",
        ".cs",
        ".fs",
        ".vb",
        ".go",
        ".rs",
        ".rb",
        ".erb",
        ".php",
        ".swift",
        ".m",
        ".mm",
        ".dart",
        ".lua",
        ".r",
        ".jl",
        ".pl",
        ".pm",
        ".ex",
        ".exs",
        ".erl",
        ".hrl",
        ".clj",
        ".cljs",
        ".hs",
        ".ml",
        ".mli",
        ".zig",
        ".nim",
        ".sol",
        ".sql",
        ".graphql",
        ".gql",
        ".proto",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".bat",
        ".cmd",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".vue",
        ".svelte",
        ".astro",
        ".tf",
        ".hcl",
        ".v",
        ".sv",
        ".f90",
        ".f95",
    }
)

CONFIG_EXTENSIONS = frozenset(
    {
        ".json",
        ".jsonc",
        ".toml",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".gradle",
        ".cmake",
        ".properties",
        ".env.example",
    }
)

DOC_TEXT_EXTENSIONS = frozenset({".md", ".mdx", ".rst", ".txt", ".license"})

# Well-known project marker files (lowercase names).
PROJECT_MARKER_FILES = frozenset(
    {
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "pipfile",
        "poetry.lock",
        "uv.lock",
        "cargo.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "composer.json",
        "gemfile",
        "cmakelists.txt",
        "makefile",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "tsconfig.json",
        "jsconfig.json",
        "vite.config.js",
        "vite.config.ts",
        "vite.config.mjs",
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "pubspec.yaml",
        "mix.exs",
        "build.sbt",
        "meson.build",
        "manage.py",
        "index.html",
    }
)

PROJECT_MARKER_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".sln", ".xcodeproj")

ALLOWED_ASSET_DIRS = frozenset({"assets", "asset", "public", "static", "icons", "icon", "img"})

# Limits (safe defaults for a beginner-friendly local/team scanner).
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024  # 50 MB compressed upload
MAX_EXTRACTED_BYTES = 150 * 1024 * 1024  # 150 MB uncompressed project files
MAX_FILE_COUNT = 10_000
MAX_COMPRESSION_RATIO = 80.0
MAX_SINGLE_RASTER_ASSET_BYTES = 256 * 1024  # 256 KB max for small public/assets .png/.gif
MAX_RASTER_ASSET_COUNT = 5
MAX_RASTER_ASSET_RATIO = 0.05  # <= 5% of meaningful files
MIN_CODE_FILE_BYTES = 20
MIN_TOTAL_CODE_BYTES = 50

# Suspicious camera/screenshot filename patterns.
_CAMERA_NAME_RE = re.compile(
    r"^(img|dsc|pxl|vid|mov|dji|dcim|photo|selfie|screenshot|whatsapp[\s_-]?(image|video))[\s_-]*\d",
    re.IGNORECASE,
)

# Binary magic-byte signatures to catch renamed/disguised files.
_MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xd8\xff", "JPEG image"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"BM", "BMP image"),
    (b"II*\x00", "TIFF image"),
    (b"MM\x00*", "TIFF image"),
    (b"8BPS", "Photoshop PSD"),
    (b"\x1a\x45\xdf\xa3", "MKV/WebM video"),
    (b"%PDF-", "PDF document"),
    (b"MZ", "Windows executable"),
    (b"\x7fELF", "Linux executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O/Java class binary"),
    (b"PK\x03\x04", "ZIP/Office archive"),
    (b"PK\x05\x06", "ZIP archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b\x08", "GZIP archive"),
    (b"ID3", "MP3 audio"),
    (b"fLaC", "FLAC audio"),
    (b"OggS", "OGG media"),
    (b"SQLite format 3\x00", "SQLite database"),
)

_RIFF_MEDIA_TYPES = {
    b"WEBP": "WebP image",
    b"AVI ": "AVI video",
    b"WAVE": "WAV audio",
}

_MP4_FTYP_BRANDS = frozenset(
    {
        b"isom",
        b"iso2",
        b"mp41",
        b"mp42",
        b"avc1",
        b"qt  ",
        b"M4V ",
        b"M4A ",
        b"3gp4",
        b"3gp5",
        b"3gp6",
        b"heic",
        b"heix",
        b"hevc",
        b"mif1",
        b"msf1",
        b"avif",
        b"avis",
    }
)

IssueCategory = Literal[
    "video",
    "photo",
    "audio",
    "executable",
    "disguised_media",
    "binary_code",
    "document_only",
    "raster_asset_policy",
    "archive_security",
    "not_a_project",
]


class FileIssue(BaseModel):
    """A single file or rule violation detected during project validation."""

    category: IssueCategory
    path: str
    reason: str
    size_bytes: int | None = None


class ValidationReport(BaseModel):
    """Structured outcome returned by :class:`ProjectValidator`."""

    valid: bool
    source_name: str
    summary: str
    total_files_scanned: int = 0
    ignored_files: int = 0
    code_files: int = 0
    config_files: int = 0
    doc_files: int = 0
    allowed_assets: list[str] = Field(default_factory=list)
    total_code_bytes: int = 0
    languages: dict[str, int] = Field(default_factory=dict)
    markers_found: list[str] = Field(default_factory=list)
    issues: list[FileIssue] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


def _format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def _is_zip_header(header: bytes) -> bool:
    return header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))


def sniff_disguised_binary(header: bytes) -> str | None:
    """Return a human-readable media/binary label if ``header`` matches a binary format."""
    if not header:
        return None

    # MP4 / MOV / M4A / HEIC / AVIF ISO Base Media File Format: offset 4 == b"ftyp"
    if len(header) >= 12 and header[4:8] == b"ftyp":
        brand = header[8:12]
        if brand in {b"heic", b"heix", b"hevc", b"mif1", b"msf1"}:
            return "HEIC image"
        if brand in {b"avif", b"avis"}:
            return "AVIF image"
        if brand == b"M4A ":
            return "M4A audio"
        if brand in _MP4_FTYP_BRANDS:
            return "MP4/MOV video"
        return "ISO media container"

    # RIFF containers (WebP, AVI, WAV)
    if len(header) >= 12 and header[:4] == b"RIFF":
        subtype = header[8:12]
        if subtype in _RIFF_MEDIA_TYPES:
            return _RIFF_MEDIA_TYPES[subtype]

    # MPEG-TS video stream (sync byte 0x47 at 188-byte intervals)
    if len(header) >= 377 and header[0] == 0x47 and header[188] == 0x47 and header[376] == 0x47:
        return "MPEG-TS video stream"

    for sig, label in _MAGIC_SIGNATURES:
        if header.startswith(sig):
            # Avoid false positive on 2-byte `BM` text files (e.g., `BM = ...`).
            if sig == b"BM" and len(header) >= 14:
                # BMP files store reserved zero bytes at offsets 6..10 and valid pixel offset.
                if header[6:10] != b"\x00\x00\x00\x00":
                    continue
            # Avoid false positive on 2-byte `MZ` text files (e.g., `MZ = ...`).
            if sig == b"MZ" and b"\x00" not in header[:64]:
                continue
            return label

    return None


def _read_head(path: Path, length: int = 1024) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(length)
    except OSError:
        return b""


def _looks_like_text(sample: bytes) -> bool:
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # Tolerate trailing cut-off multibyte UTF-8 sequence when reading a fixed prefix.
        try:
            sample[:-4].decode("utf-8")
            return True
        except UnicodeDecodeError:
            # Check printable ASCII ratio for Latin-1 legacy source files.
            non_printable = sum(1 for b in sample if b < 9 or (13 < b < 32))
            return (non_printable / len(sample)) < 0.05


def _is_ignored_part(part: str) -> bool:
    return part in IGNORED_DIR_NAMES or part.lower() == "__macosx"


def _is_project_marker(name_lower: str) -> bool:
    return name_lower in PROJECT_MARKER_FILES or name_lower.endswith(PROJECT_MARKER_SUFFIXES)


def _in_allowed_asset_dir(rel_parts: tuple[str, ...]) -> bool:
    dir_parts = {p.lower() for p in rel_parts[:-1]}
    return bool(dir_parts & ALLOWED_ASSET_DIRS)


def _validate_zip_member_path(info: zipfile.ZipInfo) -> PurePosixPath:
    raw = info.filename.replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise ProjectValidationError(
            f"Archive contains an unsafe absolute path: {info.filename}",
            report={
                "valid": False,
                "reasons": [f"Unsafe absolute path inside ZIP: {info.filename}"],
            },
        )
    posix = PurePosixPath(raw)
    if ".." in posix.parts:
        raise ProjectValidationError(
            f"Archive contains an unsafe parent traversal path: {info.filename}",
            report={
                "valid": False,
                "reasons": [f"Unsafe path traversal inside ZIP: {info.filename}"],
            },
        )
    # Reject symlinks inside ZIP archives (POSIX S_IFLNK = 0o120000).
    mode = (info.external_attr >> 16) & 0o170000
    if mode == stat.S_IFLNK:
        raise ProjectValidationError(
            f"Archive contains a symbolic link which is not allowed: {info.filename}",
            report={
                "valid": False,
                "reasons": [f"Symbolic links are not allowed inside ZIP: {info.filename}"],
            },
        )
    return posix


def _unwrap_single_root(root: Path) -> Path:
    """If ``root`` contains only a single subdirectory (e.g. GitHub zip), return it."""
    entries = [
        p
        for p in root.iterdir()
        if p.name.lower() not in IGNORED_FILE_NAMES and not _is_ignored_part(p.name)
    ]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return root


class ProjectValidator:
    """Validates that uploaded archives or folders are genuine source code projects."""

    def __init__(
        self,
        *,
        max_archive_bytes: int = MAX_ARCHIVE_BYTES,
        max_extracted_bytes: int = MAX_EXTRACTED_BYTES,
        max_file_count: int = MAX_FILE_COUNT,
        max_compression_ratio: float = MAX_COMPRESSION_RATIO,
        max_single_raster_asset_bytes: int = MAX_SINGLE_RASTER_ASSET_BYTES,
        max_raster_asset_count: int = MAX_RASTER_ASSET_COUNT,
        max_raster_asset_ratio: float = MAX_RASTER_ASSET_RATIO,
        min_code_file_bytes: int = MIN_CODE_FILE_BYTES,
        min_total_code_bytes: int = MIN_TOTAL_CODE_BYTES,
    ) -> None:
        self.max_archive_bytes = max_archive_bytes
        self.max_extracted_bytes = max_extracted_bytes
        self.max_file_count = max_file_count
        self.max_compression_ratio = max_compression_ratio
        self.max_single_raster_asset_bytes = max_single_raster_asset_bytes
        self.max_raster_asset_count = max_raster_asset_count
        self.max_raster_asset_ratio = max_raster_asset_ratio
        self.min_code_file_bytes = min_code_file_bytes
        self.min_total_code_bytes = min_total_code_bytes

    def validate_upload_header(self, filename: str, header: bytes, size_bytes: int) -> None:
        """Fail fast if a directly uploaded file is not a valid ZIP archive."""
        safe_name = Path(filename).name or "upload"
        ext = Path(safe_name).suffix.lower()
        if size_bytes <= 0:
            raise self._error(safe_name, "Uploaded file is empty.")
        if size_bytes > self.max_archive_bytes:
            raise self._error(
                safe_name,
                f"Archive is too large ({_format_bytes(size_bytes)}). "
                f"Maximum allowed is {_format_bytes(self.max_archive_bytes)}.",
            )

        detected = sniff_disguised_binary(header)
        if detected and not detected.startswith("ZIP"):
            raise self._error(
                safe_name,
                f"'{safe_name}' is a {detected}, not a project ZIP archive. "
                "Photos, videos, audio, documents, and executables are not accepted.",
                issue=FileIssue(
                    category="photo"
                    if "image" in detected.lower() or "psd" in detected.lower()
                    else "video"
                    if "video" in detected.lower()
                    else "disguised_media",
                    path=safe_name,
                    reason=f"Detected {detected} from file signature",
                    size_bytes=size_bytes,
                ),
            )

        if ext in VIDEO_EXTENSIONS:
            raise self._error(
                safe_name,
                f"Video files like '{safe_name}' are not allowed. Upload a code project.",
                issue=FileIssue(category="video", path=safe_name, reason="Video file upload"),
            )
        if ext in PHOTO_EXTENSIONS or ext in RASTER_ASSET_EXTENSIONS:
            raise self._error(
                safe_name,
                f"Photo/image files like '{safe_name}' are not allowed. Upload a code project.",
                issue=FileIssue(category="photo", path=safe_name, reason="Image file upload"),
            )
        if ext in AUDIO_EXTENSIONS:
            raise self._error(
                safe_name,
                f"Audio files like '{safe_name}' are not allowed. Upload a code project.",
                issue=FileIssue(category="audio", path=safe_name, reason="Audio file upload"),
            )
        if ext != ".zip":
            raise self._error(
                safe_name,
                f"Only .zip project archives (or folders via Choose Folder) are accepted; "
                f"got '{safe_name}'.",
            )
        if not _is_zip_header(header):
            raise self._error(
                safe_name,
                f"'{safe_name}' does not appear to be a valid ZIP archive.",
            )

    def validate_and_extract_zip(
        self,
        zip_path: Path,
        dest_dir: Path,
        *,
        source_name: str | None = None,
    ) -> tuple[Path, ValidationReport]:
        """Safely extract ``zip_path`` into ``dest_dir`` and validate it is a real project.

        On failure, removes ``dest_dir`` and raises :class:`ProjectValidationError`.
        """
        display_name = source_name or zip_path.name
        size_bytes = zip_path.stat().st_size if zip_path.is_file() else 0
        header = _read_head(zip_path, 1024)
        self.validate_upload_header(display_name, header, size_bytes)

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                infos = zf.infolist()
                total_uncompressed = 0
                file_count = 0
                to_extract: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []

                for info in infos:
                    posix = _validate_zip_member_path(info)
                    if info.is_dir():
                        continue
                    if any(_is_ignored_part(part) for part in posix.parts):
                        continue
                    if posix.name.lower() in IGNORED_FILE_NAMES:
                        continue

                    file_count += 1
                    if file_count > self.max_file_count:
                        raise self._error(
                            display_name,
                            f"Archive contains too many files (>{self.max_file_count}). "
                            "Exclude folders like node_modules or .venv and try again.",
                            issue=FileIssue(
                                category="archive_security",
                                path=display_name,
                                reason=f"Exceeded {self.max_file_count} files limit",
                            ),
                        )

                    total_uncompressed += max(0, info.file_size)
                    if total_uncompressed > self.max_extracted_bytes:
                        raise self._error(
                            display_name,
                            "Extracted archive exceeds maximum allowed size of "
                            f"{_format_bytes(self.max_extracted_bytes)}.",
                            issue=FileIssue(
                                category="archive_security",
                                path=display_name,
                                reason="Exceeded max extracted size",
                            ),
                        )

                    if info.compress_size > 0 and info.file_size > 1024 * 1024:
                        ratio = info.file_size / info.compress_size
                        if ratio > self.max_compression_ratio:
                            raise self._error(
                                display_name,
                                f"Suspicious compression ratio detected for '{info.filename}'.",
                                issue=FileIssue(
                                    category="archive_security",
                                    path=str(posix),
                                    reason=f"Compression ratio {ratio:.0f}x exceeds safety limit",
                                ),
                            )
                    to_extract.append((info, posix))

                dest_dir.mkdir(parents=True, exist_ok=True)
                dest_root = dest_dir.resolve()
                written_total = 0

                for info, posix in to_extract:
                    target = (dest_root / Path(*posix.parts)).resolve()
                    if not target.is_relative_to(dest_root):
                        raise self._error(
                            display_name,
                            f"Archive entry escapes target folder: {info.filename}",
                            issue=FileIssue(
                                category="archive_security",
                                path=str(posix),
                                reason="Zip Slip path escape blocked",
                            ),
                        )
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, target.open("wb") as dst:
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            written_total += len(chunk)
                            if written_total > self.max_extracted_bytes:
                                raise self._error(
                                    display_name,
                                    "Extracted content exceeded safety limit of "
                                    f"{_format_bytes(self.max_extracted_bytes)}.",
                                )
                            dst.write(chunk)
        except zipfile.BadZipFile as exc:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise self._error(
                display_name,
                f"'{display_name}' is corrupted or not a valid ZIP archive.",
            ) from exc
        except ProjectValidationError:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise
        except OSError as exc:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise self._error(display_name, f"Failed to extract archive: {exc}") from exc

        project_root = _unwrap_single_root(dest_dir)
        report = self.validate_project_dir(project_root, source_name=display_name)
        if not report.valid:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise ProjectValidationError(report.summary, report=report.model_dump())
        return project_root, report

    def validate_project_dir(
        self,
        root: Path,
        *,
        source_name: str | None = None,
    ) -> ValidationReport:
        """Inspect ``root`` and return a structured :class:`ValidationReport`."""
        display_name = source_name or root.name or str(root)
        if not root.exists() or not root.is_dir():
            return ValidationReport(
                valid=False,
                source_name=display_name,
                summary=f"Folder not found: {display_name}",
                reasons=[f"Path does not exist or is not a directory: {display_name}"],
            )

        issues: list[FileIssue] = []
        allowed_assets: list[str] = []
        raster_assets: list[tuple[str, int, tuple[str, ...]]] = []
        markers_found: list[str] = []
        languages: Counter[str] = Counter()

        total_files_scanned = 0
        ignored_files = 0
        code_files = 0
        meaningful_code_files = 0
        config_files = 0
        doc_files = 0
        document_binary_files = 0
        total_code_bytes = 0

        for dirpath, dirnames, filenames in os.walk(root):
            # Prune ignored directories in-place so os.walk never enters them.
            pruned: list[str] = []
            for d in dirnames:
                if _is_ignored_part(d):
                    ignored_files += 1
                else:
                    pruned.append(d)
            dirnames[:] = sorted(pruned)

            for fname in sorted(filenames):
                if fname.lower() in IGNORED_FILE_NAMES:
                    ignored_files += 1
                    continue

                fpath = Path(dirpath) / fname
                try:
                    if fpath.is_symlink():
                        ignored_files += 1
                        continue
                    size = fpath.stat().st_size
                except OSError:
                    continue

                rel = fpath.relative_to(root)
                rel_str = rel.as_posix()
                name_lower = fname.lower()
                ext = fpath.suffix.lower()
                total_files_scanned += 1

                if total_files_scanned > self.max_file_count:
                    issues.append(
                        FileIssue(
                            category="archive_security",
                            path=display_name,
                            reason=f"Folder exceeds maximum limit of {self.max_file_count} files.",
                        )
                    )
                    break

                # Check project marker files.
                if _is_project_marker(name_lower):
                    markers_found.append(rel_str)

                # Hard-reject videos, photos, audio, executables.
                if ext in VIDEO_EXTENSIONS:
                    issues.append(
                        FileIssue(
                            category="video",
                            path=rel_str,
                            reason="Video files are not allowed in project uploads.",
                            size_bytes=size,
                        )
                    )
                    continue

                if ext in PHOTO_EXTENSIONS:
                    issues.append(
                        FileIssue(
                            category="photo",
                            path=rel_str,
                            reason="Photo/image files are not allowed in project uploads.",
                            size_bytes=size,
                        )
                    )
                    continue

                if ext in AUDIO_EXTENSIONS:
                    issues.append(
                        FileIssue(
                            category="audio",
                            path=rel_str,
                            reason="Audio files are not allowed in project uploads.",
                            size_bytes=size,
                        )
                    )
                    continue

                if ext in EXECUTABLE_EXTENSIONS:
                    issues.append(
                        FileIssue(
                            category="executable",
                            path=rel_str,
                            reason="Executable or installer binaries are not allowed.",
                            size_bytes=size,
                        )
                    )
                    continue

                if ext in RASTER_ASSET_EXTENSIONS:
                    raster_assets.append((rel_str, size, rel.parts))
                    continue

                if ext in SMALL_ICON_EXTENSIONS:
                    if ext == ".svg":
                        head = _read_head(fpath, 512)
                        detected = sniff_disguised_binary(head)
                        if detected:
                            issues.append(
                                FileIssue(
                                    category="disguised_media",
                                    path=rel_str,
                                    reason=f"File disguised as SVG contains {detected}.",
                                    size_bytes=size,
                                )
                            )
                            continue
                    if size <= self.max_single_raster_asset_bytes:
                        allowed_assets.append(rel_str)
                    else:
                        issues.append(
                            FileIssue(
                                category="photo",
                                path=rel_str,
                                reason=(
                                    f"Oversized image/icon ({_format_bytes(size)}) "
                                    "is not allowed."
                                ),
                                size_bytes=size,
                            )
                        )
                    continue

                if ext in DOCUMENT_EXTENSIONS:
                    document_binary_files += 1
                    continue

                if ext in NESTED_ARCHIVE_EXTENSIONS:
                    ignored_files += 1
                    continue

                # Check source code files (with content sniffing to block disguised media!).
                if ext in CODE_EXTENSIONS or name_lower in {"dockerfile", "makefile", "gemfile"}:
                    head = _read_head(fpath, 1024)
                    detected = sniff_disguised_binary(head)
                    if detected:
                        issues.append(
                            FileIssue(
                                category="disguised_media",
                                path=rel_str,
                                reason=(
                                    f"Disguised {detected} found inside source file extension "
                                    f"'{ext or name_lower}'."
                                ),
                                size_bytes=size,
                            )
                        )
                        continue
                    if not _looks_like_text(head):
                        issues.append(
                            FileIssue(
                                category="binary_code",
                                path=rel_str,
                                reason="Source file contains binary data instead of readable code.",
                                size_bytes=size,
                            )
                        )
                        continue

                    code_files += 1
                    total_code_bytes += size
                    if size >= self.min_code_file_bytes:
                        meaningful_code_files += 1
                    lang_key = ext if ext else name_lower
                    languages[lang_key] += 1
                    continue

                # Config / manifest files.
                if (
                    ext in CONFIG_EXTENSIONS
                    or name_lower.startswith(".env")
                    or _is_project_marker(name_lower)
                ):
                    head = _read_head(fpath, 512)
                    detected = sniff_disguised_binary(head)
                    if detected:
                        issues.append(
                            FileIssue(
                                category="disguised_media",
                                path=rel_str,
                                reason=f"Disguised {detected} found in config file.",
                                size_bytes=size,
                            )
                        )
                        continue
                    config_files += 1
                    continue

                if ext in DOC_TEXT_EXTENSIONS or name_lower in {"readme", "license", "notice"}:
                    head = _read_head(fpath, 512)
                    detected = sniff_disguised_binary(head)
                    if detected:
                        issues.append(
                            FileIssue(
                                category="disguised_media",
                                path=rel_str,
                                reason=f"Disguised {detected} found in text/markdown file.",
                                size_bytes=size,
                            )
                        )
                        continue
                    doc_files += 1
                    continue

                # Unknown extension: sniff header so renamed photos/videos can't slip through.
                head = _read_head(fpath, 1024)
                detected = sniff_disguised_binary(head)
                if detected:
                    if "video" in detected.lower():
                        cat: IssueCategory = "video"
                    elif "image" in detected.lower() or "psd" in detected.lower():
                        cat = "photo"
                    elif "audio" in detected.lower():
                        cat = "audio"
                    elif "executable" in detected.lower():
                        cat = "executable"
                    else:
                        cat = "disguised_media"
                    issues.append(
                        FileIssue(
                            category=cat,
                            path=rel_str,
                            reason=f"Unrecognized file contains {detected}.",
                            size_bytes=size,
                        )
                    )

            if total_files_scanned > self.max_file_count:
                break

        # Evaluate small raster UI assets (.png / .gif).
        # Only tiny icons/assets inside assets/public/static/icons folders within a real
        # multi-file project pass; standalone or camera/photo-named PNGs are rejected.
        non_asset_count = max(1, code_files + config_files + doc_files)
        raster_ratio = len(raster_assets) / (non_asset_count + len(raster_assets))
        for rel_str, size, parts in raster_assets:
            fname = parts[-1]
            in_asset_dir = _in_allowed_asset_dir(parts)
            is_camera_like = bool(_CAMERA_NAME_RE.match(fname))
            if (
                code_files >= 5
                and in_asset_dir
                and not is_camera_like
                and size <= self.max_single_raster_asset_bytes
                and len(raster_assets) <= self.max_raster_asset_count
                and raster_ratio <= self.max_raster_asset_ratio
            ):
                allowed_assets.append(rel_str)
            else:
                reason = "Photo/image files are not allowed in project uploads."
                if is_camera_like:
                    reason = "Looks like a personal photo or screenshot."
                elif size > self.max_single_raster_asset_bytes:
                    reason = (
                        f"Image exceeds {_format_bytes(self.max_single_raster_asset_bytes)} limit "
                        f"({_format_bytes(size)})."
                    )
                elif not in_asset_dir:
                    reason = (
                        "Images are only allowed as small UI icons inside "
                        "assets/, public/, or static/ folders of a larger code project."
                    )
                issues.append(
                    FileIssue(
                        category="photo",
                        path=rel_str,
                        reason=reason,
                        size_bytes=size,
                    )
                )

        # Build human-readable rejection reasons.
        reasons: list[str] = []
        counts = Counter(issue.category for issue in issues)
        if counts["video"]:
            reasons.append(f"Contains {counts['video']} video file(s), which are not allowed.")
        if counts["photo"]:
            reasons.append(
                f"Contains {counts['photo']} photo/image file(s), which are not allowed."
            )
        if counts["audio"]:
            reasons.append(f"Contains {counts['audio']} audio file(s), which are not allowed.")
        if counts["executable"]:
            reasons.append(
                f"Contains {counts['executable']} executable/installer file(s), "
                "which are not allowed."
            )
        if counts["disguised_media"]:
            reasons.append(
                f"Detected {counts['disguised_media']} disguised media/binary file(s) "
                "renamed with a code or text extension."
            )
        if counts["binary_code"]:
            reasons.append(
                f"Detected {counts['binary_code']} source file(s) containing binary bytes "
                "instead of readable code."
            )
        if counts["archive_security"]:
            reasons.append("Folder or archive exceeded security/size limits.")

        if total_files_scanned == 0:
            reasons.append("Folder is empty (no project files found).")
            issues.append(
                FileIssue(
                    category="not_a_project",
                    path=display_name,
                    reason="No files were found after skipping OS/cache folders.",
                )
            )
        elif code_files == 0:
            if document_binary_files > 0:
                reasons.append(
                    f"No source code files found — only {document_binary_files} document file(s) "
                    "(PDF/Word/PPT/Excel)."
                )
                issues.append(
                    FileIssue(
                        category="document_only",
                        path=display_name,
                        reason="Contains documents instead of source code.",
                    )
                )
            elif not counts["photo"] and not counts["video"] and not counts["audio"]:
                reasons.append("No source code files found in this folder.")
                issues.append(
                    FileIssue(
                        category="not_a_project",
                        path=display_name,
                        reason="Missing source code files (.py, .js, .ts, .java, .c, .go, etc.).",
                    )
                )
        else:
            has_marker = len(markers_found) > 0
            if meaningful_code_files == 0 or total_code_bytes < self.min_total_code_bytes:
                reasons.append(
                    "Code files are empty or too tiny to be a real project "
                    f"(found {_format_bytes(total_code_bytes)} of source code)."
                )
                issues.append(
                    FileIssue(
                        category="not_a_project",
                        path=display_name,
                        reason="Insufficient real source code content.",
                    )
                )
            elif not has_marker and meaningful_code_files < 2:
                reasons.append(
                    "Not enough project structure: include either a project config file "
                    "(e.g. package.json, pyproject.toml, requirements.txt, Cargo.toml) "
                    "or at least 2 real source code files."
                )
                issues.append(
                    FileIssue(
                        category="not_a_project",
                        path=display_name,
                        reason="Single source file without any project manifest/config.",
                    )
                )

        valid = len(reasons) == 0
        if valid:
            top_langs = ", ".join(f"{ext} ({n})" for ext, n in languages.most_common(4))
            summary = f"Verified project: {code_files} code file(s) [{top_langs}]"
            if markers_found:
                summary += f", {len(markers_found)} project config marker(s)"
        else:
            summary = reasons[0]

        return ValidationReport(
            valid=valid,
            source_name=display_name,
            summary=summary,
            total_files_scanned=total_files_scanned,
            ignored_files=ignored_files,
            code_files=code_files,
            config_files=config_files,
            doc_files=doc_files,
            allowed_assets=allowed_assets,
            total_code_bytes=total_code_bytes,
            languages=dict(languages.most_common(12)),
            markers_found=markers_found[:12],
            issues=issues[:40],
            reasons=reasons,
        )

    def _error(
        self,
        source_name: str,
        message: str,
        *,
        issue: FileIssue | None = None,
    ) -> ProjectValidationError:
        report = ValidationReport(
            valid=False,
            source_name=source_name,
            summary=message,
            issues=[issue] if issue else [],
            reasons=[message],
        )
        return ProjectValidationError(message, report=report.model_dump())
