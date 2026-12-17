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
