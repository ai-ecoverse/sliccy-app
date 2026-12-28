#!/usr/bin/env python3
import plistlib
import sys


def lists_certificate(profile, leaf):
    if not leaf or not isinstance(profile, dict):
        return False
    listed = profile.get('DeveloperCertificates')
    return isinstance(listed, list) and leaf in listed


def main(argv):
    if len(argv) != 3:
        print('usage: profile_certificate.py <decoded-profile.plist> <leaf-certificate.der>', file=sys.stderr)
        return 2
    try:
        with open(argv[1], 'rb') as source:
            profile = plistlib.load(source)
        with open(argv[2], 'rb') as source:
            leaf = source.read()
        matches = lists_certificate(profile, leaf)
    except Exception:
        matches = False
    if not matches:
        print("The provisioning profile doesn't list the signing certificate.", file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
