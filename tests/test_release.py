import base64
import csv
import hashlib
import io
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

import sirr_release as r

PREFIX = 'sirr_web_audit-0.22.0.dist-info/'
NAME = 'sirr_web_audit-0.22.0-py3-none-any.whl'


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name); self.wheel = self.root/NAME
        self.files = {'sirr_release.py':b'pass\n', PREFIX+'METADATA':b'Metadata-Version: 2.4\nName: sirr-web-audit\nVersion: 0.22.0\nRequires-Dist: cryptography; extra == "trust"\n',
                      PREFIX+'WHEEL':b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
                      PREFIX+'entry_points.txt':b'[console_scripts]\nsirr-release = sirr_release:main\n',
                      PREFIX+'top_level.txt':b'sirr_release\n', PREFIX+'licenses/LICENSE':b'MIT fixture'}

    def build(self, path=None, alter=None, duplicate=False, symlink=False):
        path = path or self.wheel
        files = dict(self.files); record = io.StringIO(newline=''); writer = csv.writer(record)
        for name,data in files.items():
            writer.writerow([name,'sha256='+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('='),len(data)])
        writer.writerow([PREFIX+'RECORD','','']); files[PREFIX+'RECORD'] = record.getvalue().encode()
        if alter: alter(files)
        with zipfile.ZipFile(path,'w') as z:
            for name,data in files.items():
                item = zipfile.ZipInfo(name)
                if symlink and name=='sirr_release.py': item.external_attr = 0o120777 << 16
                z.writestr(item,data)
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore',UserWarning); z.writestr('sirr_release.py',b'x')
        return path

    def test_valid(self):
        report = r.inspect(self.build())
        self.assertEqual(report['record_integrity'],'pass'); self.assertEqual(len(report['files']),7)
        self.assertEqual(report['modules'],['sirr_release']); self.assertFalse(report['expected_digest_matched'])

    def test_pinned(self):
        self.build(); self.assertTrue(r.inspect(self.wheel,r.sha(self.wheel.read_bytes()))['expected_digest_matched'])

    def test_wrong_digest(self):
        with self.assertRaises(ValueError): r.inspect(self.build(),'0'*64)

    def test_tamper(self):
        with self.assertRaises(ValueError): r.inspect(self.build(alter=lambda f:f.update({'sirr_release.py':b'forged'})))

    def test_missing(self):
        with self.assertRaises(ValueError): r.inspect(self.build(alter=lambda f:f.pop('sirr_release.py')))

    def test_extra(self):
        with self.assertRaises(ValueError): r.inspect(self.build(alter=lambda f:f.update({'sirr_extra.py':b'x'})))

    def test_traversal(self):
        self.files['../escape.py']=b'x'
        with self.assertRaises(ValueError): r.inspect(self.build())

    def test_duplicate(self):
        with self.assertRaises(ValueError): r.inspect(self.build(duplicate=True))

    def test_symlink(self):
        with self.assertRaises(ValueError): r.inspect(self.build(symlink=True))

    def test_member_budget(self):
        self.build()
        with patch.object(r,'MAX_MEMBER',1),self.assertRaises(ValueError): r.inspect(self.wheel)

    def test_archive_budget(self):
        self.build()
        with patch.object(r,'MAX_ARCHIVE',1),self.assertRaises(ValueError): r.inspect(self.wheel)

    def test_total_budget(self):
        self.build()
        with patch.object(r,'MAX_EXPANDED',1),self.assertRaises(ValueError): r.inspect(self.wheel)

    def test_file_budget(self):
        self.build()
        with patch.object(r,'MAX_FILES',1),self.assertRaises(ValueError): r.inspect(self.wheel)

    def test_record_self(self):
        with self.assertRaises(ValueError): r.inspect(self.build(alter=lambda f:f.update({PREFIX+'RECORD':f[PREFIX+'RECORD'].replace(b'RECORD,,',b'RECORD,,0')})))

    def test_record_duplicate(self):
        with self.assertRaises(ValueError): r.inspect(self.build(alter=lambda f:f.update({PREFIX+'RECORD':f[PREFIX+'RECORD']+f[PREFIX+'RECORD']})))

    def test_wrong_version(self):
        self.files[PREFIX+'METADATA']=self.files[PREFIX+'METADATA'].replace(b'0.22.0',b'0.21.0')
        with self.assertRaises(ValueError): r.inspect(self.build())

    def test_bad_script(self):
        self.files[PREFIX+'entry_points.txt']=b'[console_scripts]\nsirr-release = other:main\n'
        with self.assertRaises(ValueError): r.inspect(self.build())

    def test_sbom(self):
        report=r.sbom(r.inspect(self.build()))
        self.assertEqual(report['bomFormat'],'CycloneDX'); self.assertEqual(report['compositions'][0]['aggregate'],'incomplete')
        self.assertEqual(report['metadata']['component']['properties'][0]['value'],'cryptography; extra == "trust"')

    def test_compare(self):
        self.build(); other=self.root/'second'; other.mkdir(); other=other/NAME
        self.build(other); self.assertTrue(r.compare(self.wheel,other)['identical_archive'])
        self.files['sirr_release.py']=b'# changed\n'; self.build(other)
        report=r.compare(self.wheel,other); self.assertFalse(report['identical_archive']); self.assertIn('sirr_release.py',report['changed_files'])

    def test_rehashed_forgery_requires_pin(self):
        self.build(); fingerprint=r.sha(self.wheel.read_bytes())
        self.files['sirr_release.py']=b'# altered\n'; self.build()
        self.assertEqual(r.inspect(self.wheel)['record_integrity'],'pass')
        with self.assertRaises(ValueError): r.inspect(self.wheel,fingerprint)

    def test_exclusive_output(self):
        self.build(); out=self.root/'report.json'; out.write_text('keep')
        self.assertEqual(r.main(['inspect',str(self.wheel),'--output',str(out)]),2)
        self.assertEqual(out.read_text(),'keep')
