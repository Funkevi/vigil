"""Safe, in-memory unpacking of package archives.

Nothing is ever written to disk and nothing is executed. Archives are read into a
virtual file system (path -> bytes) with limits on size, file count and
compression ratio. Absolute paths, parent-directory escapes, links and device
files are refused and recorded.
"""
from __future__ import annotations

import io
import posixpath
import tarfile
import zipfile
from dataclasses import dataclass, field

from ..config import settings


class ArchiveError(Exception):
    pass


@dataclass
class VFS:
    files: dict[str, bytes] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    links: list[tuple[str, str]] = field(default_factory=list)
    total_size: int = 0

    def text(self, path: str, limit: int | None = None) -> str:
        data = self.files[path]
        if limit:
            data = data[:limit]
        return data.decode("utf-8", errors="replace")

    def find(self, basename: str) -> list[str]:
        return sorted((p for p in self.files if posixpath.basename(p) == basename), key=lambda p: p.count("/"))

    def merge(self, other: "VFS", prefix: str) -> None:
        for p, b in other.files.items():
            self.files[f"{prefix}/{p}"] = b
        self.skipped += [f"{prefix}/{s}" for s in other.skipped]
        self.links += [(f"{prefix}/{a}", b) for a, b in other.links]
        self.total_size += other.total_size


def _clean(name: str) -> str | None:
    name = name.replace("\\", "/")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        return None
    norm = posixpath.normpath(name)
    if norm.startswith("..") or norm in (".", ""):
        return None
    return norm


def _limits() -> tuple[int, int, int]:
    return settings.max_unpacked_mb * 1024 * 1024, settings.max_files, 200  # max ratio


def unpack(data: bytes, filename: str) -> VFS:
    lower = filename.lower()
    if lower.endswith((".whl", ".zip", ".egg")) or data[:4] == b"PK\x03\x04":
        return _unpack_zip(data)
    if lower.endswith((".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar")) or data[:2] == b"\x1f\x8b":
        return _unpack_tar(data)
    raise ArchiveError(f"Unsupported archive type: {filename}")


def _unpack_tar(data: bytes) -> VFS:
    max_total, max_files, max_ratio = _limits()
    vfs = VFS()
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as e:
        raise ArchiveError(f"Corrupt tar archive: {e}") from e
    with tf:
        count = 0
        for m in tf:
            count += 1
            if count > max_files:
                vfs.skipped.append(f"<truncated after {max_files} entries>")
                break
            path = _clean(m.name)
            if path is None:
                vfs.skipped.append(f"{m.name} (unsafe path)")
                continue
            if m.issym() or m.islnk():
                vfs.links.append((path, m.linkname))
                continue
            if not m.isfile():
                if not m.isdir():
                    vfs.skipped.append(f"{path} (special file)")
                continue
            if vfs.total_size + m.size > max_total:
                vfs.skipped.append(f"{path} (size limit)")
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            content = f.read(m.size + 1)
            vfs.total_size += len(content)
            vfs.files[path] = content
    if len(data) and vfs.total_size / max(len(data), 1) > max_ratio * 10:
        raise ArchiveError("Compression ratio too high (possible archive bomb)")
    return vfs


def _unpack_zip(data: bytes) -> VFS:
    max_total, max_files, max_ratio = _limits()
    vfs = VFS()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise ArchiveError(f"Corrupt zip archive: {e}") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            vfs.skipped.append(f"<truncated after {max_files} entries>")
            infos = infos[:max_files]
        for info in infos:
            if info.is_dir():
                continue
            path = _clean(info.filename)
            if path is None:
                vfs.skipped.append(f"{info.filename} (unsafe path)")
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                vfs.links.append((path, zf.read(info).decode("utf-8", "replace")[:300]))
                continue
            if info.compress_size and info.file_size / info.compress_size > max_ratio and info.file_size > 10_000_000:
                vfs.skipped.append(f"{path} (compression ratio)")
                continue
            if vfs.total_size + info.file_size > max_total:
                vfs.skipped.append(f"{path} (size limit)")
                continue
            try:
                content = zf.read(info)
            except (RuntimeError, zipfile.BadZipFile, NotImplementedError) as e:
                vfs.skipped.append(f"{path} ({e})")
                continue
            vfs.total_size += len(content)
            vfs.files[path] = content
    return vfs
