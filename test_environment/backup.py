from pathlib import Path

def make_backup(source: str) -> Path:
    return Path(source).with_suffix('.bak')
