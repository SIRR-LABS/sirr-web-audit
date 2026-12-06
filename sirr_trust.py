"""Detached Ed25519 authentication for stable local SIRR COMMAND bundles."""
from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import sys
import warnings

import sirr_command as command
import sirr_evidence as evidence

VERSION = '0.21.0'
DOMAIN = b'SIRR-COMMAND-BUNDLE-ED25519-V1\x00'
KEY_LIMIT = 16384


def backend():
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:
        raise ValueError('Install the optional trust dependency') from exc
    return serialization, ed25519, InvalidSignature, UnsupportedAlgorithm


def manifest_bytes(bundle):
    bundle = Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir() or {p.name for p in bundle.iterdir()} != {*command.FILES, 'manifest.json'}:
        raise ValueError('Expected complete three-file COMMAND bundle')
    return command.read_file(bundle/'manifest.json', evidence.MAX_INPUT)


def validate(bundle, raw):
    # Validate the exact manifest bytes that will be signed or were verified.
    manifest = command.decode(raw)
    if not isinstance(manifest, dict) or manifest.get('schema') != 'sirr-command-bundle/1' or manifest.get('version') != command.VERSION:
        raise ValueError('Unsupported bundle manifest')
    entries = manifest.get('files')
    if not isinstance(entries, dict) or set(entries) != set(command.FILES):
        raise ValueError('Unexpected bundle file list')
    for name in command.FILES:
        content = command.read_file(Path(bundle)/name, command.MAX_REPORT)
        record = entries[name]
        if not isinstance(record, dict) or type(record.get('bytes')) is not int or record != {'sha256':command.sha(content), 'bytes':len(content)}:
            raise ValueError('Bundle integrity mismatch: '+name)
        if name == 'report.json':
            report = command.decode(content)
            if not isinstance(report, dict) or report.get('schema') != 'sirr-correlation/1' or report.get('gate') not in ('pass','fail','unknown','not_requested') or report['gate'] != manifest.get('gate'):
                raise ValueError('Inconsistent report gate or schema')
    return manifest['gate']


def outside(bundle, path):
    path = Path(path)
    if path.resolve().is_relative_to(Path(bundle).resolve()):
        raise ValueError('Signature must be outside the bundle')
    return path


def result(raw, public, gate, action):
    return {'schema':'sirr-trust/1','version':VERSION,'algorithm':'Ed25519',
            'action':action,'authentication':'pass' if action=='verify' else 'signed',
            'manifest_sha256':command.sha(raw),'public_key_sha256':command.sha(public.public_bytes_raw()),
            'gate':gate,'note':'Authenticates exact manifest bytes and listed report files relative to the supplied key; not the accuracy, freshness or provenance of underlying observations.'}


def sign(bundle, key, signature):
    _, ed, _, _ = backend()
    if not isinstance(key, ed.Ed25519PrivateKey):
        raise ValueError('Expected Ed25519 private key')
    signature = outside(bundle, signature)
    raw = manifest_bytes(bundle)
    gate = validate(bundle, raw)
    proof = key.sign(DOMAIN + raw)
    with signature.open('xb') as stream:
        stream.write(proof)
    return result(raw,key.public_key(),gate,'sign')


def verify(bundle, public, signature):
    _, ed, invalid, _ = backend()
    if not isinstance(public, ed.Ed25519PublicKey):
        raise ValueError('Expected independently trusted Ed25519 public key')
    proof = command.read_file(outside(bundle, signature), 64)
    if len(proof) != 64:
        raise ValueError('Invalid signature length')
    raw = manifest_bytes(bundle)
    try:
        public.verify(proof, DOMAIN + raw)
    except invalid as exc:
        raise ValueError('Signature authentication failed') from exc
    gate = validate(bundle, raw)
    return result(raw,public,gate,'verify')


def load_key(path, private=False, password=None):
    ser, ed, _, unsupported = backend()
    raw = command.read_file(Path(path), KEY_LIMIT)
    try:
        if private:
            if not password:
                raise ValueError('Encrypted private key and nonempty passphrase required')
            key = ser.load_pem_private_key(raw,password=password)
            expected = ed.Ed25519PrivateKey
        else:
            key = ser.load_pem_public_key(raw)
            expected = ed.Ed25519PublicKey
    except (ValueError,TypeError,unsupported) as exc:
        raise ValueError('Key loading failed; check PEM format, algorithm and passphrase') from exc
    if not isinstance(key, expected):
        raise ValueError('Only Ed25519 keys supported')
    return key


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version',action='version',version=VERSION)
    sub = parser.add_subparsers(dest='action',required=True)
    for action in ('sign','verify'):
        p = sub.add_parser(action)
        p.add_argument('bundle',type=Path)
        p.add_argument('--private-key' if action=='sign' else '--public-key',type=Path,required=True)
        p.add_argument('--signature',type=Path,required=True)
    args = parser.parse_args(argv)
    try:
        if args.action=='sign':
            if not sys.stdin.isatty():
                raise ValueError('Interactive terminal required for private-key passphrase')
            with warnings.catch_warnings():
                warnings.simplefilter('error',getpass.GetPassWarning)
                password = getpass.getpass('Encrypted private-key passphrase: ').encode('utf-8')
            key = load_key(args.private_key,private=True,password=password)
            report = sign(args.bundle,key,args.signature)
        else:
            report = verify(args.bundle,load_key(args.public_key),args.signature)
        print(json.dumps(report,indent=2,allow_nan=False))
        return 0
    except (OSError,ValueError,TypeError,RecursionError,EOFError,getpass.GetPassWarning) as exc:
        print('Trust operation failed: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
