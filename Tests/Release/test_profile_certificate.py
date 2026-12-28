from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'script/sign_and_notarize.sh'
START = 'embedded_profile="$signed_app/Contents/embedded.provisionprofile"'
END = '/usr/bin/ditto -c -k --keepParent "$signed_app" "$artifact_dir/Sliccy-notarize.zip"'
MESSAGE = "The provisioning profile doesn't list the signing certificate"
CODESIGN = '''#!/bin/bash
for argument in "$@"; do
  case "$argument" in --extract-certificates=*) prefix="${argument#*=}" ;; esac
done
[[ -f "$FIXTURE/leaf.der" ]] || exit 1
cp "$FIXTURE/leaf.der" "${prefix}0"
'''
SECURITY = '''#!/bin/bash
[[ "$1 $2 $3" == "cms -D -i" ]] || exit 1
[[ -s "$4" ]] || exit 1
cat "$4"
'''


def certificate(directory, name):
    target = directory / f'{name}.der'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', f'/CN={name}',
                    '-keyout', str(directory / f'{name}.key'), '-outform', 'DER', '-out', str(target)],
                   check=True, capture_output=True)
    return target.read_bytes()


class ProfileCertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            cls.signing = certificate(Path(directory), 'signing')
            cls.other = certificate(Path(directory), 'other')

    def check(self, profile, leaf):
        script = SCRIPT.read_text()
        block = script[script.index(START):script.index(END)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = root / 'Sliccy.app/Contents'
            contents.mkdir(parents=True)
            scratch = root / 'scratch'
            scratch.mkdir()
            if profile is not None:
                (contents / 'embedded.provisionprofile').write_bytes(profile)
            if leaf is not None:
                (root / 'leaf.der').write_bytes(leaf)
            for name, body in (('codesign', CODESIGN), ('security', SECURITY)):
                stub = root / name
                stub.write_text(body)
                stub.chmod(0o755)
                self.assertIn(f'/usr/bin/{name}', block)
                block = block.replace(f'/usr/bin/{name}', f'"$FIXTURE/{name}"')
            result = subprocess.run(
                ['/bin/bash', '-c', f'set -euo pipefail\n{block}\necho continued', str(SCRIPT)],
                env={'FIXTURE': directory, 'RUNNER_TEMP': str(scratch), 'signed_app': str(contents.parent),
                     'PATH': f'{Path(sys.executable).parent}:/usr/bin:/bin'},
                capture_output=True, text=True)
            self.assertEqual(list(scratch.iterdir()), [])
            return result

    def assert_passes(self, profile, leaf):
        result = self.check(profile, leaf)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, 'continued\n', ''))

    def assert_refused(self, profile, leaf):
        result = self.check(profile, leaf)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(len(result.stderr.splitlines()), 1)
        self.assertTrue(result.stderr.startswith(MESSAGE), result.stderr)

    def test_a_profile_listing_the_signing_certificate_passes(self):
        for listed in ([self.signing], [self.other, self.signing]):
            with self.subTest(count=len(listed)):
                self.assert_passes(plistlib.dumps({'DeveloperCertificates': listed}), self.signing)

    def test_a_profile_without_the_signing_certificate_is_refused(self):
        for name, profile in (('other', {'DeveloperCertificates': [self.other]}),
                              ('empty', {'DeveloperCertificates': []}),
                              ('missing', {}),
                              ('not a list', {'DeveloperCertificates': self.signing}),
                              ('not a dictionary', [self.signing])):
            with self.subTest(name):
                self.assert_refused(plistlib.dumps(profile), self.signing)

    def test_unreadable_input_is_refused(self):
        listed = plistlib.dumps({'DeveloperCertificates': [self.signing, b'']})
        for name, profile, leaf in (('empty profile', b'', self.signing),
                                    ('damaged profile', b'not a property list', self.signing),
                                    ('truncated profile', listed[:-20], self.signing),
                                    ('unsigned app', listed, None),
                                    ('empty certificate', listed, b'')):
            with self.subTest(name):
                self.assert_refused(profile, leaf)

    def test_an_app_without_a_profile_passes(self):
        self.assert_passes(None, None)

    def test_the_check_runs_after_signing_and_before_notarization(self):
        script = SCRIPT.read_text()
        call = script.index('python3 "$(dirname "$0")/profile_certificate.py"')
        self.assertLess(script.rindex('/usr/bin/codesign --force'), script.index(START))
        self.assertLess(script.index('--entitlements "$app_entitlements" "$signed_app"'), script.index(START))
        self.assertLess(script.index(START), call)
        self.assertLess(call, script.index(END))
        self.assertLess(call, script.index('notarytool submit'))


if __name__ == '__main__':
    unittest.main()
