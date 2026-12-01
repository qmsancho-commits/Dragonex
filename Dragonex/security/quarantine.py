from pathlib import Path
import shutil, uuid

class Quarantine:
    def __init__(self, base):
        self.folder = Path(base) / "Quarantine"
        self.folder.mkdir(parents=True, exist_ok=True)

    def isolate(self, source):
        source = Path(source)
        target = self.folder / (uuid.uuid4().hex + "_" + source.name)
        shutil.move(str(source), str(target))
        return target
