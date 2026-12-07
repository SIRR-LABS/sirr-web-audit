"""Stage the namespaced companion wheel from a trusted SIRR source checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import re

MODULES = ('atlas_lab','center_lab','fortress_lab','integration_lab','network_lab','nexus_lab',
           'render_delta','spider_lab','titan_lab','ultra_lab','visibility_lab','search_console_import','workstation_cli')
METADATA = '''[build-system]
requires = ["setuptools>=77"]
build-backend = "setuptools.build_meta"
[project]
name = "sirr-workstation"
version = "0.2.3"
description = "Experimental offline SIRR evidence workstation"
requires-python = ">=3.10"
license = "MIT"
license-files = ["LICENSE"]
dependencies = ["sirr-web-audit==0.27.0"]
[project.scripts]
sirr-workstation = "sirr_workstation.workstation_cli:main"
[tool.setuptools]
packages = ["sirr_workstation"]
'''


def stage(source, destination):
    source=Path(source); destination=Path(destination)
    inputs={name:(source/(name+'.py')).read_bytes() for name in MODULES}
    license_bytes=(source.parent.parent/'LICENSE').read_bytes()
    destination.mkdir(); pkg=destination/'sirr_workstation'; pkg.mkdir()
    (pkg/'__init__.py').write_bytes(b'"""Experimental SIRR workstation companion."""\n')
    pattern='|'.join(MODULES); inventory={}
    for name, raw in inputs.items():
        code=raw.decode('utf-8')
        code=re.sub(r'^(\s*)import ('+pattern+r') as (\w+)$',r'\1from . import \2 as \3',code,flags=re.M)
        code=re.sub(r'^(\s*)from ('+pattern+r') import ',r'\1from .\2 import ',code,flags=re.M)
        compile(code,name+'.py','exec')
        data=code.encode('utf-8'); (pkg/(name+'.py')).write_bytes(data)
        inventory[name+'.py']={'source_sha256':hashlib.sha256(raw).hexdigest(),'packaged_sha256':hashlib.sha256(data).hexdigest()}
    (destination/'LICENSE').write_bytes(license_bytes)
    (destination/'pyproject.toml').write_bytes(METADATA.encode('utf-8'))
    return inventory


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('destination',type=Path); args=p.parse_args()
    print(json.dumps(stage(Path(__file__).resolve().parent,args.destination),indent=2,sort_keys=True))


if __name__=='__main__': main()
