from pathlib import Path

from vigil.registry.archive import VFS

FIX = Path(__file__).parent / "fixtures"


def load_fixture(name: str, prefix: str = "") -> VFS:
    root = FIX / name
    vfs = VFS()
    for p in root.rglob("*"):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            vfs.files[f"{prefix}/{rel}" if prefix else rel] = p.read_bytes()
    vfs.total_size = sum(len(b) for b in vfs.files.values())
    return vfs


def pack_fixture(name: str) -> tuple[str, bytes]:
    """Pack a fixture directory into a registry-style archive (npm .tgz or sdist .tar.gz)."""
    import io
    import tarfile
    root = FIX / name
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for p in sorted(root.rglob("*")):
            if p.is_file():
                data = p.read_bytes().replace(b"\r\n", b"\n")
                ti = tarfile.TarInfo(p.relative_to(root).as_posix())
                ti.size = len(data)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(data))
    top = next(root.iterdir()).name
    fname = f"{name}.tgz" if top == "package" else f"{top}.tar.gz"
    return fname, buf.getvalue()
