import json
import os
import shutil
import subprocess
import tempfile
import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "script"))
from release_metadata import configuration
from semantic_metadata import next_configuration


def feed(version='7.1.0', build='70100'):
    return f'''<rss xmlns:s="http://www.andymatuschak.org/xml-namespaces/sparkle"><channel><item>
      <s:version>{build}</s:version><s:shortVersionString>{version}</s:shortVersionString>
    </item></channel></rss>'''


class SemanticMetadataTests(unittest.TestCase):
    def test_feed_build_increases_even_when_checkout_baseline_is_stale(self):
        baseline = configuration()
        result = next_configuration(baseline, '7.2.1', 'v7.2.0', 'v7.2.0', feed('7.2.0', '90000'))
        self.assertEqual(result['build'], '90001')
        self.assertEqual(result['version'], '7.2.1')
        for key in ['publicEDKey', 'feedURL', 'minimumSystemVersion']:
            self.assertEqual(result[key], baseline[key])
        self.assertEqual(baseline, configuration())

    def test_major_and_large_minor_versions_do_not_collide_in_build_numbers(self):
        baseline = {**configuration(), 'build': '70100'}
        for version in ['8.0.0', '7.100.0', '7.1.100']:
            result = next_configuration(baseline, version, 'v7.1.0', 'v7.1.0', feed())
            self.assertEqual(result['build'], '70101')

    def test_refuse_stale_missing_mismatched_or_invalid_feed(self):
        baseline = {**configuration(), 'build': '70100'}
        for version, tag, xml in [
            ('7.1.0', 'v7.1.0', feed()), ('7.0.0', 'v7.1.0', feed()),
            ('7.2.0-beta.1', 'v7.1.0', feed()), ('7.2.0', 'v7.1.0', feed('7.0.0')),
            ('7.2.0', 'v7.1.0', feed(build='invalid')), ('7.2.0', 'v7.1.0', '<rss/>'),
            ('7.2.0', '--help', feed()),
        ]:
            with self.assertRaises(ValueError):
                next_configuration(baseline, version, tag, tag, xml)

    def test_refuse_missing_or_newer_published_release(self):
        for published in [None, 'v7.2.0', 'v7.3.0']:
            with self.assertRaises(ValueError):
                next_configuration(configuration(), '7.2.0', 'v7.1.0', published,
                                   feed((published or 'v7.1.0')[1:]))


GH_STUB = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
state = json.loads(Path(os.environ['GH_STUB_STATE']).read_text())
args = sys.argv[1:]
if args[0] == 'api':
    assert '--paginate' in args
    for page in state['pages']:
        print(json.dumps(page))
elif args[:2] == ['release', 'download']:
    if args[2] not in state['feeds']:
        sys.exit('release not found')
    (Path(args[args.index('--dir') + 1]) / 'appcast.xml').write_text(state['feeds'][args[2]])
else:
    sys.exit('unexpected gh call')
"""


class PublishedFeedTests(unittest.TestCase):
    def prepare(self, version, previous_tag, pages, feeds):
        with tempfile.TemporaryDirectory(prefix='sliccy-metadata-test-') as directory:
            root = Path(directory)
            source = Path(__file__).resolve().parents[2]
            shutil.copytree(source / 'script', root / 'script', ignore=shutil.ignore_patterns('__pycache__'))
            (root / 'release').mkdir()
            baseline = json.dumps({**configuration(), 'version': '7.0.0', 'build': '70000'})
            (root / 'release/version.json').write_text(baseline)
            (root / 'bin').mkdir()
            (root / 'bin/gh').write_text(GH_STUB)
            (root / 'bin/gh').chmod(0o755)
            (root / 'state.json').write_text(json.dumps({'pages': pages, 'feeds': feeds}))
            env = {**os.environ, 'PATH': f'{root / "bin"}:{os.environ["PATH"]}',
                   'GH_STUB_STATE': str(root / 'state.json')}
            env.pop('AWS_BEARER_TOKEN_BEDROCK', None)
            result = subprocess.run(
                [sys.executable, str(root / 'script/semantic_metadata.py')], env=env, capture_output=True, text=True,
                input=json.dumps({'version': version, 'notes': '### Bug Fixes\n\n* recover',
                                  'previousTag': previous_tag}))
            written = (root / 'release/version.json').read_text()
            if result.returncode:
                self.assertEqual(written, baseline)
                return None, result.stderr
            return json.loads(written), result.stderr

    def test_previous_tag_without_a_release_uses_the_newest_published_feed(self):
        pages = [[{'tag_name': 'v7.12.9'}, {'tag_name': 'v7.12.10'}], [{'tag_name': 'v7.9.0'}]]
        feeds = {'v7.12.10': feed('7.12.10', '70150'), 'v7.12.9': feed('7.12.9', '70149')}
        config, error = self.prepare('7.13.1', 'v7.13.0', pages, feeds)
        self.assertIsNotNone(config, error)
        self.assertEqual((config['version'], config['build']), ('7.13.1', '70151'))

    def test_published_previous_tag_provides_the_feed(self):
        config, error = self.prepare('7.12.11', 'v7.12.10', [[{'tag_name': 'v7.12.10'}, {'tag_name': 'v7.12.9'}]],
                                     {'v7.12.10': feed('7.12.10', '70150')})
        self.assertIsNotNone(config, error)
        self.assertEqual((config['version'], config['build']), ('7.12.11', '70151'))

    def test_drafts_prereleases_and_other_tags_are_skipped(self):
        pages = [[{'tag_name': 'v7.13.0', 'draft': True}, {'tag_name': 'v7.12.11', 'prerelease': True},
                  {'tag_name': 'v7.14.0-beta.1'}, {'tag_name': 'v7.12.10', 'draft': False, 'prerelease': False}]]
        config, error = self.prepare('7.13.1', 'v7.13.0', pages, {
            'v7.13.0': feed('7.13.0', '90000'), 'v7.12.11': feed('7.12.11', '80000'),
            'v7.12.10': feed('7.12.10', '70150')})
        self.assertIsNotNone(config, error)
        self.assertEqual(config['build'], '70151')

    def test_release_stops_without_a_usable_published_feed(self):
        for pages, feeds, message in [
            ([[]], {}, 'No published release'),
            ([[{'tag_name': 'v7.13.0', 'draft': True}]], {'v7.13.0': feed('7.13.0')}, 'No published release'),
            ([[{'tag_name': 'v7.12.10'}, {'tag_name': 'v7.12.9'}]], {'v7.12.9': feed('7.12.9')}, 'release not found'),
            ([[{'tag_name': 'v7.12.10'}]], {'v7.12.10': feed('7.12.9')}, 'does not match'),
            ([[{'tag_name': 'v7.14.0'}]], {'v7.14.0': feed('7.14.0')}, 'must increase'),
        ]:
            with self.subTest(message=message, pages=pages):
                config, error = self.prepare('7.13.1', 'v7.13.0', pages, feeds)
                self.assertIsNone(config)
                self.assertIn(message, error)
