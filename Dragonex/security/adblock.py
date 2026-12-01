from urllib.parse import urlparse
import json
from pathlib import Path

class DomainFilter:
    def __init__(self, config_path):
        self.config_path = Path(config_path)
        self.reload()

    def reload(self):
        data = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.ads = set(data.get("block_domains", []))
        self.trackers = set(data.get("tracker_domains", []))

    @staticmethod
    def matches(host, domains):
        return any(host == d or host.endswith("." + d) for d in domains)

    def blocked(self, url, block_ads=True, block_trackers=True):
        host = (urlparse(url).hostname or "").lower()
        return ((block_ads and self.matches(host, self.ads)) or
                (block_trackers and self.matches(host, self.trackers)))
