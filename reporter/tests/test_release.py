import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ReleaseTest(unittest.TestCase):
    """Версия образов в docker-compose.yml — та же, что сверху в CHANGELOG.md."""

    def test_versions(self):
        compose = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
        tags = dict(re.findall(r'image:.*ghcr\.io/3apa3a-3aho3a/(rwmon-[a-z-]+):(\S+)', compose))
        latest = re.search(r'^## (\S+) ', (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8'), re.M)[1]
        self.assertEqual(tags, {'rwmon-reporter': latest, 'rwmon-xray-checker': latest})
