#!/usr/bin/env python3
import json
import re
import sys
import subprocess
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET
from release_metadata import configuration, newest_published_tag, parse_releases

config = configuration()
releases = parse_releases(open(sys.argv[1]).read())
current = tuple(map(int, config['version'].split('.')))
for release in releases:
    if release['tag_name'] == 'v' + config['version']:
        if release.get('draft'):
            raise SystemExit('Release draft already exists; inspect it before publishing.')
        names = [a['name'] for a in release.get('assets', [])]
        dmg = f'Sliccy-{config["version"]}.dmg'
        present = dmg in names
        if not present and 'DMG-SHA256SUMS' in names:
            raise SystemExit('Partial DMG publication; inspect existing assets.')
        print('package_dmg=' + ('false' if present else 'true'))
        print('publish=false')
        break
    match = re.fullmatch(r'v(\d+)\.(\d+)\.(\d+)', release['tag_name'])
    if match and not release.get('prerelease') and tuple(map(int, match.groups())) >= current:
        raise SystemExit('Release version must increase.')
else:
    previous = newest_published_tag(releases)
    if previous:
        with tempfile.TemporaryDirectory(prefix='sliccy-previous-feed-') as d:
            subprocess.run(['gh', 'release', 'download', previous, '--repo', 'ai-ecoverse/sliccy-app', '--pattern', 'appcast.xml', '--dir', d], check=True)
            root = ET.fromstring((Path(d)/'appcast.xml').read_bytes())
            builds = [int(x.text) for x in root.findall('.//{http://www.andymatuschak.org/xml-namespaces/sparkle}version')]
            if not builds or int(config['build']) <= max(builds):
                raise SystemExit('Release build must increase beyond the published appcast.')
    print('publish=true')
