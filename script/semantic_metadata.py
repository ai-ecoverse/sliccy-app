#!/usr/bin/env python3
"""Generate ephemeral build metadata from semantic-release and the published feed."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from release_metadata import ROOT, configuration, newest_published_tag, parse_releases
import user_notes

SPARKLE = '{http://www.andymatuschak.org/xml-namespaces/sparkle}'
REPOSITORY = 'ai-ecoverse/sliccy-app'


def next_configuration(config, version, previous_tag, published_tag, feed):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('Only stable semantic versions can be published')
    previous_build = int(config['build'])
    if previous_tag:
        if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', previous_tag):
            raise ValueError('Invalid previous release tag')
        if not published_tag:
            raise ValueError('No published release provides the previous feed')
        for tag in (previous_tag, published_tag):
            if user_notes.key(version) <= user_notes.key(tag[1:]):
                raise ValueError('Release version must increase')
        items = ET.fromstring(feed).findall('channel/item')
        if len(items) != 1 or items[0].findtext(SPARKLE + 'shortVersionString') != published_tag[1:]:
            raise ValueError('Previous feed does not match the published release')
        build = items[0].findtext(SPARKLE + 'version', '')
        if not re.fullmatch(r'[1-9][0-9]*', build):
            raise ValueError('Invalid previous Sparkle build')
        previous_build = max(previous_build, int(build))
    return {**config, 'version': version, 'build': str(previous_build + 1)}


def published_feed():
    listing = subprocess.run(['gh', 'api', '--paginate', f'repos/{REPOSITORY}/releases?per_page=100'],
                             check=True, stdout=subprocess.PIPE, text=True).stdout
    tag = newest_published_tag(parse_releases(listing))
    if not tag:
        raise ValueError('No published release provides the previous feed')
    with tempfile.TemporaryDirectory(prefix='sliccy-semantic-feed-') as directory:
        subprocess.run(['gh', 'release', 'download', tag, '--repo', REPOSITORY,
                        '--pattern', 'appcast.xml', '--dir', directory], check=True)
        return tag, (Path(directory) / 'appcast.xml').read_bytes()


def main():
    request = json.load(sys.stdin)
    previous_tag = request.get('previousTag')
    published_tag, feed = published_feed() if previous_tag else (None, None)
    config = next_configuration(configuration(), request['version'], previous_tag, published_tag, feed)
    # Never commit generated metadata or add a second release commit.
    (ROOT / 'release/version.json').write_text(json.dumps(config, indent=2) + '\n')
    (ROOT / 'release/notes.md').write_text(request['notes'] + '\n')
    current = user_notes.entry(config['version'], config['build'],
                               user_notes.user_notes(request['notes'], request.get('commits', [])))
    history = user_notes.next_history(current, user_notes.previous_history(feed))
    (ROOT / 'release/update-notes.json').write_text(json.dumps(history, indent=2) + '\n')
    print(f'Sliccy {config["version"]}, Sparkle build {config["build"]}')


if __name__ == '__main__':
    main()
