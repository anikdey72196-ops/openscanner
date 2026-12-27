"""Tests for strict project validation (blocking photos, videos, disguised binaries, etc.)."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from codegraph_cli.core.exceptions import ProjectValidationError
from codegraph_cli.core.validator import ProjectValidator, sniff_disguised_binary

# Minimal valid binary headers for realistic disguise/media tests.
JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02"
MP4_BYTES = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
PDF_BYTES = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"
MPEG_TS_BYTES = (b"\x47" + b"\x00" * 187) * 3


def _make_zip(path: Path, files: dict[str, bytes | str]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data.encode("utf-8") if isinstance(data, str) else data)
    return path


def test_sniff_disguised_binary_signatures() -> None:
    assert sniff_disguised_binary(JPEG_BYTES) == "JPEG image"
    assert sniff_disguised_binary(PNG_BYTES) == "PNG image"
    assert sniff_disguised_binary(MP4_BYTES) == "MP4/MOV video"
    assert sniff_disguised_binary(PDF_BYTES) == "PDF document"
    assert sniff_disguised_binary(MPEG_TS_BYTES) == "MPEG-TS video stream"
    assert sniff_disguised_binary(b"def hello():\n    return 'world'\n") is None
    assert sniff_disguised_binary(b"BM = 'benchmark'\nexport const x = 1;\n") is None


def test_valid_python_project_zip_unwraps_github_root(tmp_path: Path) -> None:
    zip_path = _make_zip(
        tmp_path / "my-app-main.zip",
        {
            "my-app-main/pyproject.toml": '[project]\nname = "demo"\nversion = "0.1.0"\n',
            "my-app-main/src/app.py": "def run_app(name: str) -> str:\n    return f'hi {name}'\n",
            "my-app-main/src/utils.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "my-app-main/README.md": "# Demo\nSample project.\n",
        },
    )
    dest = tmp_path / "extracted"
    validator = ProjectValidator()
    project_root, report = validator.validate_and_extract_zip(zip_path, dest)

    assert report.valid is True
    assert project_root.name == "my-app-main"
    assert report.code_files == 2
    assert report.config_files == 1
    assert report.doc_files == 1
    assert "pyproject.toml" in report.markers_found


def test_rejects_photo_album_and_mixed_photos(tmp_path: Path) -> None:
    validator = ProjectValidator()

    album = tmp_path / "vacation.zip"
    _make_zip(album, {"IMG_1001.jpg": JPEG_BYTES, "IMG_1002.png": PNG_BYTES})
    with pytest.raises(ProjectValidationError, match="photo/image"):
        validator.validate_and_extract_zip(album, tmp_path / "out_album")

    mixed = tmp_path / "mixed.zip"
    _make_zip(
        mixed,
        {
            "app.py": "def main():\n    print('hello from project')\n",
            "utils.py": "def helper(x):\n    return x * 2\n",
            "selfie.jpg": JPEG_BYTES,
        },
    )
    with pytest.raises(ProjectValidationError, match="photo/image"):
        validator.validate_and_extract_zip(mixed, tmp_path / "out_mixed")


def test_rejects_videos_even_inside_large_code_project(tmp_path: Path) -> None:
    files: dict[str, bytes | str] = {
        f"mod_{i}.py": f"def func_{i}(value: int) -> int:\n    return value + {i}\n"
        for i in range(6)
    }
    files["pyproject.toml"] = '[project]\nname = "demo"\n'
    files["clip.mp4"] = MP4_BYTES
    zip_path = _make_zip(tmp_path / "with_video.zip", files)

    dest = tmp_path / "out_video"
    validator = ProjectValidator()
    with pytest.raises(ProjectValidationError, match="video"):
        validator.validate_and_extract_zip(zip_path, dest)
    assert not dest.exists()


def test_rejects_disguised_media_and_mpeg_ts_as_code(tmp_path: Path) -> None:
    validator = ProjectValidator()

    fake_py = tmp_path / "fake.zip"
    _make_zip(
        fake_py,
        {
            "main.py": JPEG_BYTES,
            "utils.py": "def real_fn(a: int) -> int:\n    return a + 1\n",
            "pyproject.toml": '[project]\nname = "fake"\n',
        },
    )
    with pytest.raises(ProjectValidationError, match="disguised"):
        validator.validate_and_extract_zip(fake_py, tmp_path / "out_fake")

    fake_ts = tmp_path / "fake_ts.zip"
    _make_zip(
        fake_ts,
        {
            "movie.ts": MPEG_TS_BYTES,
            "index.ts": "export function greet(name: string): string { return name; }\n",
            "package.json": '{"name": "demo"}',
        },
    )
    with pytest.raises(ProjectValidationError, match="disguised"):
        validator.validate_and_extract_zip(fake_ts, tmp_path / "out_ts")


def test_rejects_direct_non_zip_photo_or_video_upload(tmp_path: Path) -> None:
    validator = ProjectValidator()

    photo = tmp_path / "photo.jpg"
    photo.write_bytes(JPEG_BYTES)
    with pytest.raises(ProjectValidationError, match="JPEG image"):
        validator.validate_and_extract_zip(photo, tmp_path / "out_photo")

    renamed = tmp_path / "photo.zip"
    renamed.write_bytes(JPEG_BYTES)
    with pytest.raises(ProjectValidationError, match="JPEG image"):
        validator.validate_and_extract_zip(renamed, tmp_path / "out_renamed")


def test_rejects_document_only_empty_and_single_tiny_file(tmp_path: Path) -> None:
    validator = ProjectValidator()

    docs = tmp_path / "docs.zip"
    _make_zip(docs, {"report.pdf": PDF_BYTES, "notes.txt": "just some lecture notes"})
    with pytest.raises(ProjectValidationError, match="No source code files found"):
        validator.validate_and_extract_zip(docs, tmp_path / "out_docs")

    empty = tmp_path / "empty.zip"
    _make_zip(empty, {".DS_Store": b"junk"})
    with pytest.raises(ProjectValidationError, match="empty"):
        validator.validate_and_extract_zip(empty, tmp_path / "out_empty")

    tiny = tmp_path / "tiny.zip"
    _make_zip(tiny, {"a.py": "x=1\n"})
    with pytest.raises(ProjectValidationError, match="too tiny|empty"):
        validator.validate_and_extract_zip(tiny, tmp_path / "out_tiny")

    single_no_manifest = tmp_path / "single.zip"
    _make_zip(
        single_no_manifest,
        {"script.py": "def greeting(name: str) -> str:\n    return f'hello {name} from script'\n"},
    )
    with pytest.raises(ProjectValidationError, match="Not enough project structure"):
        validator.validate_and_extract_zip(single_no_manifest, tmp_path / "out_single")


def test_rejects_zip_slip_traversal(tmp_path: Path) -> None:
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../escape.py", "print('pwned')\n")

    validator = ProjectValidator()
    with pytest.raises(ProjectValidationError, match="traversal"):
        validator.validate_and_extract_zip(zip_path, tmp_path / "out_evil")


def test_allows_small_ui_icon_inside_real_web_project(tmp_path: Path) -> None:
    files: dict[str, bytes | str] = {
        f"src/comp_{i}.ts": f"export function component{i}(): string {{ return 'ok-{i}'; }}\n"
        for i in range(20)
    }
    files["package.json"] = '{"name": "web-app", "version": "1.0.0"}\n'
    files["public/logo.png"] = PNG_BYTES

    zip_path = _make_zip(tmp_path / "web_app.zip", files)
    _, report = ProjectValidator().validate_and_extract_zip(zip_path, tmp_path / "out_web")

    assert report.valid is True
    assert report.allowed_assets == ["public/logo.png"]
    assert report.code_files == 20


def test_ignores_node_modules_and_venv_in_local_dir(tmp_path: Path) -> None:
    repo = tmp_path / "proj"
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "banner.jpg").write_bytes(JPEG_BYTES)
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "proj"}', encoding="utf-8")
    (repo / "src" / "index.js").write_text(
        "export function start(port) {\n  return `running on ${port}`;\n}\n",
        encoding="utf-8",
    )

    report = ProjectValidator().validate_project_dir(repo)
    assert report.valid is True
    assert report.code_files == 1
    assert report.issues == []
