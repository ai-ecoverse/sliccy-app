import datetime
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'script'))
from icloud_entitlements import entitlements


def profile(**changes):
    granted = {
        'com.apple.application-identifier': 'S8LB56P782.ai.sliccy.mac',
        'com.apple.developer.team-identifier': 'S8LB56P782',
        'com.apple.developer.ubiquity-kvstore-identifier': 'S8LB56P782.*',
        'keychain-access-groups': ['S8LB56P782.*'],
    }
    granted.update(changes.pop('granted', {}))
    value = {
        'TeamIdentifier': ['S8LB56P782'],
        'ProvisionsAllDevices': True,
        'ExpirationDate': datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=300),
        'Entitlements': granted,
    }
    value.update(changes)
    return value


class ICloudEntitlementTests(unittest.TestCase):
    def test_developer_id_profile_yields_only_the_shared_key_value_container(self):
        expected = {
            'com.apple.application-identifier': 'S8LB56P782.ai.sliccy.mac',
            'com.apple.developer.team-identifier': 'S8LB56P782',
            'com.apple.developer.ubiquity-kvstore-identifier': 'S8LB56P782.ai.sliccy.trays',
        }
        self.assertEqual(entitlements(profile()), expected)
        exact = profile(granted={'com.apple.developer.ubiquity-kvstore-identifier': 'S8LB56P782.ai.sliccy.trays'})
        self.assertEqual(entitlements(exact), expected)

    def test_a_profile_with_sliccy_browsers_container_adds_production_cloudkit_and_push(self):
        cloud = {
            'com.apple.developer.icloud-container-identifiers': ['iCloud.ai.sliccy.browser'],
            'com.apple.developer.icloud-services': '*',
            'com.apple.developer.icloud-container-environment': ['Development', 'Production'],
            'com.apple.developer.aps-environment': 'production',
        }
        result = entitlements(profile(granted=cloud))
        self.assertEqual(result['com.apple.developer.icloud-container-identifiers'], ['iCloud.ai.sliccy.browser'])
        self.assertEqual(result['com.apple.developer.icloud-services'], ['CloudKit'])
        self.assertEqual(result['com.apple.developer.icloud-container-environment'], 'Production')
        self.assertEqual(result['com.apple.developer.aps-environment'], 'production')
        self.assertEqual(result['com.apple.developer.ubiquity-kvstore-identifier'], 'S8LB56P782.ai.sliccy.trays')
        # Today's profile lists no container, so the app keeps key-value storage only.
        self.assertNotIn('com.apple.developer.icloud-services',
                         entitlements(profile(granted={'com.apple.developer.icloud-container-identifiers': [],
                                                       'com.apple.developer.icloud-services': '*'})))
        self.assertNotIn('com.apple.developer.icloud-services',
                         entitlements(profile(granted={**cloud, 'com.apple.developer.icloud-container-identifiers': ['iCloud.other']})))
        for missing in ({'com.apple.developer.icloud-services': ['CloudDocuments']},
                        {'com.apple.developer.icloud-container-environment': 'Development'},
                        {'com.apple.developer.aps-environment': 'development'}):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                entitlements(profile(granted={**cloud, **missing}))

    def test_other_apps_teams_debug_development_or_expired_profiles_are_refused(self):
        refused = [
            profile(granted={'com.apple.application-identifier': 'S8LB56P782.com.slicc.sliccstart'}),
            profile(TeamIdentifier=['OTHERTEAM1']),
            profile(granted={'com.apple.developer.team-identifier': 'OTHERTEAM1'}),
            profile(granted={'com.apple.security.get-task-allow': True}),
            profile(ProvisionsAllDevices=False),
            profile(ExpirationDate=datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)),
            profile(granted={'com.apple.developer.ubiquity-kvstore-identifier': 'S8LB56P782.ai.sliccy.mac'}),
            profile(granted={'com.apple.developer.ubiquity-kvstore-identifier': '*'}),
            profile(Entitlements=None),
        ]
        for value in refused:
            with self.subTest(value=value), self.assertRaises(ValueError):
                entitlements(value)

    def test_command_writes_nothing_for_a_rejected_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory) / 'profile.plist', Path(directory) / 'entitlements.plist'
            source.write_bytes(plistlib.dumps(profile(ProvisionsAllDevices=False)))
            result = subprocess.run([sys.executable, str(ROOT / 'script/icloud_entitlements.py'), str(source), str(target)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(target.exists())
            source.write_bytes(plistlib.dumps(profile()))
            subprocess.run([sys.executable, str(ROOT / 'script/icloud_entitlements.py'), str(source), str(target)], check=True)
            self.assertIn('com.apple.developer.ubiquity-kvstore-identifier', plistlib.loads(target.read_bytes()))

    def test_signing_adds_icloud_only_to_release_apps_with_the_optional_profile(self):
        script = (ROOT / 'script/sign_and_notarize.sh').read_text()
        self.assertIn('if [[ "${SLICCY_RELEASE:-0}" == 1 && -n "${SLICCY_MAC_PROVISIONING_PROFILE_BASE64:-}" ]]; then', script)
        self.assertIn('--entitlements "$app_entitlements" "$signed_app"', script)
        # Diagnostic helpers keep the empty entitlements.
        self.assertIn('--identifier ai.sliccy.proof-helper --entitlements "$artifact_dir/entitlements.plist" "$helper"', script)
        self.assertEqual(script.count('app_entitlements="$artifact_dir/app-entitlements.plist"'), 1)
        workflow = (ROOT / '.github/workflows/signing.yml').read_text()
        self.assertIn('SLICCY_MAC_PROVISIONING_PROFILE_BASE64: ${{ secrets.SLICCY_MAC_PROVISIONING_PROFILE_BASE64 }}', workflow)

    def test_signing_adds_the_app_group_only_to_release_apps(self):
        script = (ROOT / 'script/sign_and_notarize.sh').read_text()
        block = script[script.index('# Releases share the app group'):script.index('unset SLICCY_MAC_PROVISIONING_PROFILE_BASE64')]
        self.assertIn('if [[ "${SLICCY_RELEASE:-0}" == 1 ]]; then', block)
        # The group is added to a copy, so the helpers' empty entitlements stay empty,
        # and to whatever the app had, with or without the iCloud profile.
        self.assertIn('/usr/bin/ditto "$app_entitlements" "$artifact_dir/release-entitlements.plist"', block)
        self.assertIn('string S8LB56P782.ai.sliccy\' "$artifact_dir/release-entitlements.plist"', block)
        self.assertEqual(script.count('S8LB56P782.ai.sliccy\''), 1)
        self.assertIn('--identifier ai.sliccy.proof-helper --entitlements "$artifact_dir/entitlements.plist" "$helper"', script)
        self.assertLess(script.index('# Releases share the app group'), script.index('--entitlements "$app_entitlements" "$signed_app"'))

    def test_release_entitlements_gain_the_app_group_with_and_without_icloud(self):
        block = (ROOT / 'script/sign_and_notarize.sh').read_text()
        block = block[block.index('# Releases share the app group'):block.index('unset SLICCY_MAC_PROVISIONING_PROFILE_BASE64')]
        for release, start, expected in [
            ('1', {}, {'com.apple.security.application-groups': ['S8LB56P782.ai.sliccy']}),
            ('1', {'com.apple.developer.ubiquity-kvstore-identifier': 'S8LB56P782.ai.sliccy.trays'},
             {'com.apple.developer.ubiquity-kvstore-identifier': 'S8LB56P782.ai.sliccy.trays',
              'com.apple.security.application-groups': ['S8LB56P782.ai.sliccy']}),
            ('0', {}, {}),
        ]:
            with tempfile.TemporaryDirectory() as directory:
                given = Path(directory) / 'app-entitlements.plist'
                given.write_bytes(plistlib.dumps(start))
                empty = Path(directory) / 'entitlements.plist'
                empty.write_bytes(plistlib.dumps({}))
                result = subprocess.run(
                    ['/bin/bash', '-c', f'set -euo pipefail\n{block}\nprintf %s "$app_entitlements"'],
                    env={'SLICCY_RELEASE': release, 'artifact_dir': directory, 'app_entitlements': str(given),
                         'PATH': '/usr/bin:/bin'},
                    capture_output=True, text=True, check=True)
                self.assertEqual(plistlib.loads(Path(result.stdout).read_bytes()), expected or start)
                self.assertEqual(plistlib.loads(empty.read_bytes()), {})


if __name__ == '__main__':
    unittest.main()
