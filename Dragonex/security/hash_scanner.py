import hashlib, json
from pathlib import Path
import shutil, subprocess

class HashScanner:
    def __init__(self, config_path):
        self.config_path = Path(config_path)

    def sha256(self, path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    def scan(self, path):
        digest = self.sha256(path)
        config = json.loads(self.config_path.read_text(encoding="utf-8"))
        if digest.lower() in {x.lower() for x in config.get("known_bad_sha256", [])}:
            return {"status": "DETECTED", "sha256": digest, "engine": "Local SHA-256 signatures"}
        clam = shutil.which("clamscan")
        if clam:
            proc = subprocess.run([clam, "--no-summary", str(path)], capture_output=True,
                                  text=True, timeout=120)
            if proc.returncode == 1:
                return {"status": "DETECTED", "sha256": digest, "engine": "ClamAV",
                        "details": proc.stdout.strip() or proc.stderr.strip()}
            if proc.returncode == 0:
                return {"status": "NO_DETECTION", "sha256": digest, "engine": "ClamAV"}
            return {"status": "UNVERIFIED", "sha256": digest, "engine": "ClamAV",
                    "details": proc.stderr.strip()}
        return {"status": "UNVERIFIED", "sha256": digest, "engine": "SHA-256 only; ClamAV unavailable",
                "details": "No local signature match. This is not proof that the file is safe."}
