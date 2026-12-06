"""Inspect restricted SIRR wheels offline; never extract or execute archive content."""
from __future__ import annotations

import argparse
import base64
import csv
import configparser
from email import policy
from email.parser import BytesParser
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import sys
import zipfile
import zlib

import sirr_command as command

VERSION = '0.22.0'
MAX_ARCHIVE = 16_000_000
MAX_EXPANDED = 32_000_000
MAX_MEMBER = 8_000_000
MAX_FILES = 256
META = {'METADATA', 'WHEEL', 'RECORD', 'entry_points.txt', 'top_level.txt', 'licenses/LICENSE'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect(path, expected=None):
    path = Path(path)
    match = re.fullmatch(r'sirr_web_audit-([0-9]+\.[0-9]+\.[0-9]+)-py3-none-any\.whl', path.name)
    if not match:
        raise ValueError('Unsupported SIRR wheel filename')
    version = match[1]
    prefix = 'sirr_web_audit-' + version + '.dist-info/'
    raw = command.read_file(path, MAX_ARCHIVE)
    fingerprint = sha(raw)
    if expected is not None and (not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected) or fingerprint != expected):
        raise ValueError('Expected archive SHA-256 mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if not 1 <= len(entries) <= MAX_FILES or sum(x.file_size for x in entries) > MAX_EXPANDED:
            raise ValueError('Archive resource budget exceeded')
        contents, folded = {}, set()
        for item in entries:
            name = item.filename
            allowed = re.fullmatch(r'sirr_[a-z][a-z0-9_]*\.py', name) or (name.startswith(prefix) and name[len(prefix):] in META)
            mode = stat.S_IFMT(item.external_attr >> 16)
            if (not allowed or item.orig_filename != name or name.casefold() in folded or item.is_dir()
                    or mode not in (0, stat.S_IFREG) or item.flag_bits & 1
                    or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or item.file_size > MAX_MEMBER):
                raise ValueError('Unsupported or duplicate archive member')
            folded.add(name.casefold())
            with archive.open(item) as stream:
                data = stream.read(item.file_size + 1)
            if len(data) != item.file_size:
                raise ValueError('Archive member size mismatch')
            contents[name] = data
    if not {prefix + name for name in META} <= contents.keys():
        raise ValueError('Missing required metadata')
    record_name = prefix + 'RECORD'
    rows = csv.reader(io.StringIO(contents[record_name].decode('utf-8'), newline=''), strict=True)
    seen = set()
    for row in rows:
        if len(row) != 3 or row[0] in seen or row[0] not in contents:
            raise ValueError('Invalid RECORD row')
        name, digest, size = row
        seen.add(name)
        if name == record_name:
            if digest or size:
                raise ValueError('RECORD self entry must be empty')
        else:
            data = contents[name]
            actual = 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode('ascii').rstrip('=')
            if digest != actual or size != str(len(data)):
                raise ValueError('RECORD mismatch: ' + name)
    if seen != contents.keys():
        raise ValueError('RECORD membership mismatch')
    metadata = BytesParser(policy=policy.default).parsebytes(contents[prefix+'METADATA'])
    wheel = BytesParser(policy=policy.default).parsebytes(contents[prefix+'WHEEL'])
    if (metadata.defects or wheel.defects or metadata.get_all('Name') != ['sirr-web-audit']
            or metadata.get_all('Version') != [version] or wheel.get_all('Tag') != ['py3-none-any']
            or wheel.get_all('Root-Is-Purelib') != ['true'] or wheel.get_all('Wheel-Version') != ['1.0']):
        raise ValueError('Inconsistent wheel metadata')
    modules = sorted(name[:-3] for name in contents if name.endswith('.py'))
    if not modules or sorted(contents[prefix+'top_level.txt'].decode('utf-8').splitlines()) != modules:
        raise ValueError('Module inventory mismatch')
    scripts = configparser.ConfigParser(interpolation=None, strict=True)
    scripts.read_string(contents[prefix+'entry_points.txt'].decode('utf-8'))
    expected_scripts = {('sirr' if m=='sirr_command' else 'sirr-audit' if m=='sirr_web_audit' else m.replace('_','-')):m+':main' for m in modules}
    if scripts.defaults() or scripts.sections() != ['console_scripts'] or dict(scripts['console_scripts']) != expected_scripts:
        raise ValueError('Unexpected console script inventory')
    return {'schema':'sirr-release/1','version':VERSION,'artifact':path.name,'artifact_sha256':fingerprint,
            'artifact_bytes':len(raw),'record_integrity':'pass','expected_digest_matched':expected is not None,
            'package':{'name':'sirr-web-audit','version':version,'requires_python':metadata.get('Requires-Python'),
                       'requires_dist':list(metadata.get_all('Requires-Dist',[])), 'provides_extra':list(metadata.get_all('Provides-Extra',[]))},
            'modules':modules,'console_scripts':expected_scripts,'files':{name:{'sha256':sha(data),'bytes':len(data)} for name,data in sorted(contents.items())},
            'limitations':['Restricted SIRR wheel profile, not a general wheel validator.',
                           'RECORD consistency is not authenticity; use an independently trusted archive digest.',
                           'Dependency declarations are not resolved transitive dependencies, installed inventory or vulnerability results.']}


def sbom(report):
    pkg = report['package']
    return {'bomFormat':'CycloneDX','specVersion':'1.6','version':1,
            'metadata':{'component':{'type':'library','name':pkg['name'],'version':pkg['version'],
                                     'bom-ref':'sirr-wheel','hashes':[{'alg':'SHA-256','content':report['artifact_sha256']}],
                                     'properties':[{'name':'sirr:requires-dist','value':str(x)} for x in pkg['requires_dist']]}},
            'compositions':[{'aggregate':'incomplete','assemblies':['sirr-wheel']}]}


def compare(first, second):
    a,b = inspect(first),inspect(second)
    if a['package'] != b['package']:
        raise ValueError('Package metadata differs')
    changes = sorted(k for k in a['files'].keys() | b['files'].keys() if a['files'].get(k) != b['files'].get(k))
    return {'schema':'sirr-release-comparison/1','version':VERSION,'first_sha256':a['artifact_sha256'],
            'second_sha256':b['artifact_sha256'],'identical_archive':a['artifact_sha256']==b['artifact_sha256'],
            'changed_files':changes,'note':'Compares two supplied wheels; does not establish independent build provenance.'}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version=VERSION)
    sub = p.add_subparsers(dest='action',required=True)
    check = sub.add_parser('inspect'); check.add_argument('wheel',type=Path); check.add_argument('--expected-sha256'); check.add_argument('--sbom',action='store_true'); check.add_argument('--output',type=Path)
    comp = sub.add_parser('compare'); comp.add_argument('first',type=Path); comp.add_argument('second',type=Path); comp.add_argument('--output',type=Path)
    a = p.parse_args(argv)
    try:
        if a.action=='inspect':
            report = inspect(a.wheel,a.expected_sha256)
            if a.sbom:
                report = sbom(report)
        else:
            report = compare(a.first,a.second)
        payload = json.dumps(report,indent=2,ensure_ascii=True,allow_nan=False)+'\n'
        if a.output:
            with a.output.open('x',encoding='utf-8') as out:
                out.write(payload)
        else:
            print(payload,end='')
        return 1 if a.action=='compare' and not report['identical_archive'] else 0
    except (OSError,ValueError,TypeError,RuntimeError,NotImplementedError,zipfile.BadZipFile,csv.Error,configparser.Error,zlib.error) as exc:
        print('Release inspection failed: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
