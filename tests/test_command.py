import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_command as c
from test_correlation import snapshot


class CommandTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.cfg=self.root/'project.json'; self.out=self.root/'bundle'
        self.config={'schema':'sirr-project/1','name':'Test','inputs':{'snapshot':'snapshot.json'}}
        self.write('snapshot.json',snapshot()); self.save()

    def write(self,name,obj):
        (self.root/name).write_text(json.dumps(obj),encoding='utf-8')

    def save(self):
        self.write('project.json',self.config)

    def test_bundle(self):
        r=c.run(self.cfg,self.out)
        self.assertEqual(set(r['files']),set(c.FILES))
        self.assertEqual(c.verify(self.out)['integrity'],'pass')
        self.assertEqual(r['gate'],'not_requested')

    def test_gate_failure(self):
        self.write('snapshot.json',snapshot('<img>')); self.write('base.json',snapshot())
        self.config['inputs']['baseline']='base.json'; self.save()
        self.assertEqual(c.main(['run',str(self.cfg),'--output-dir',str(self.out)]),1)
        self.assertEqual(c.verify(self.out)['gate'],'fail')
        self.assertEqual(c.main(['verify',str(self.out)]),0)

    def test_unknown_gate(self):
        self.write('snapshot.json',snapshot(status=503)); self.write('base.json',snapshot())
        self.config['inputs']['baseline']='base.json'; self.save()
        self.assertEqual(c.main(['run',str(self.cfg),'--output-dir',str(self.out)]),3)

    def test_tamper(self):
        c.run(self.cfg,self.out); (self.out/'report.html').write_text('changed')
        with self.assertRaises(ValueError): c.verify(self.out)

    def test_missing_marker(self):
        c.run(self.cfg,self.out); (self.out/'manifest.json').unlink()
        with self.assertRaises(ValueError): c.verify(self.out)

    def test_extra_file(self):
        c.run(self.cfg,self.out); (self.out/'extra').touch()
        with self.assertRaises(ValueError): c.verify(self.out)

    def test_existing_output(self):
        self.out.mkdir(); (self.out/'keep').write_text('keep')
        with self.assertRaises(FileExistsError): c.run(self.cfg,self.out)
        self.assertEqual((self.out/'keep').read_text(),'keep')

    def test_bad_path(self):
        for v in ('../snapshot.json','/tmp/a.json','C:\\a.json','a/b.json','CON.json','x.json:stream'):
            self.config['inputs']['snapshot']=v; self.save()
            with self.subTest(v=v),self.assertRaises(ValueError): c.project(self.cfg)

    def test_unknown_input(self):
        self.config['inputs']['extra']='snapshot.json'; self.save()
        with self.assertRaises(ValueError): c.project(self.cfg)

    def test_html_escaping(self):
        self.config['name']='<script>alert(1)</script>'; self.save(); c.run(self.cfg,self.out)
        text=(self.out/'report.html').read_text()
        self.assertNotIn('<script>',text); self.assertIn('&lt;script&gt;',text)

    def test_manifest_wrong_gate(self):
        c.run(self.cfg,self.out); path=self.out/'manifest.json'; m=json.loads(path.read_text()); m['gate']='pass'; path.write_text(json.dumps(m))
        with self.assertRaises(ValueError): c.verify(self.out)

    def test_input_budget(self):
        with patch.object(c,'MAX_TOTAL_INPUT',1),self.assertRaises(ValueError): c.run(self.cfg,self.out)
        self.assertFalse(self.out.exists())

    def test_output_budget(self):
        with patch.object(c,'MAX_REPORT',1),self.assertRaises(ValueError): c.run(self.cfg,self.out)
        self.assertFalse(self.out.exists())

    def test_hashes_deterministic(self):
        a=c.run(self.cfg,self.out); b=c.run(self.cfg,self.root/'second')
        self.assertEqual(a,b)

    def test_duplicate_json(self):
        self.cfg.write_text('{"name":"x","name":"y"}')
        with self.assertRaises(ValueError): c.project(self.cfg)

    def test_symlink_input(self):
        target=self.root/'alias.json'
        try: target.symlink_to(self.root/'snapshot.json')
        except (OSError,NotImplementedError):
            # Symlink creation may require privileges on Windows; test rejection with a mock.
            with patch.object(Path,'is_symlink',return_value=True),self.assertRaises(ValueError): c.read_file(target,100)
            return
        self.config['inputs']['snapshot']='alias.json'; self.save()
        with self.assertRaises(ValueError): c.project(self.cfg)
