import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, ec

import sirr_command as c
import sirr_trust as t


class TrustTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bundle = self.root/'bundle'
        self.proof = self.root/'report.sig'
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        snapshot = {'schema':'sirr-discovery-input/1','root':'https://example.com/',
                    'pages':[{'url':'https://example.com/','status':200,'html':'<html lang="en"><title>Home</title><main><h1>Home</h1></main></html>'}]}
        (self.root/'snapshot.json').write_text(json.dumps(snapshot),encoding='utf-8')
        config = {'schema':'sirr-project/1','name':'Synthetic fixture','inputs':{'snapshot':'snapshot.json'}}
        (self.root/'project.json').write_text(json.dumps(config),encoding='utf-8')
        c.run(self.root/'project.json',self.bundle)

    def sign(self):
        return t.sign(self.bundle,self.key,self.proof)

    def verify(self):
        return t.verify(self.bundle,self.public,self.proof)

    def test_round_trip(self):
        signed = self.sign(); verified = self.verify()
        self.assertEqual(verified['authentication'],'pass')
        self.assertEqual(signed['public_key_sha256'],verified['public_key_sha256'])
        self.assertEqual(signed['manifest_sha256'],verified['manifest_sha256'])
        self.assertEqual(verified['gate'],'not_requested')
        self.assertEqual(len(self.proof.read_bytes()),64)
        self.assertEqual(c.verify(self.bundle)['integrity'],'pass')

    def test_wrong_key(self):
        self.sign()
        with self.assertRaises(ValueError):
            t.verify(self.bundle,ed25519.Ed25519PrivateKey.generate().public_key(),self.proof)

    def test_modified_signature(self):
        self.sign(); data = bytearray(self.proof.read_bytes()); data[0] ^= 1; self.proof.write_bytes(data)
        with self.assertRaises(ValueError): self.verify()

    def test_short_signature(self):
        self.sign(); self.proof.write_bytes(b'x')
        with self.assertRaises(ValueError): self.verify()

    def test_long_signature(self):
        self.sign(); self.proof.write_bytes(self.proof.read_bytes()+b'x')
        with self.assertRaises(ValueError): self.verify()

    def test_manifest_bytes(self):
        self.sign(); p = self.bundle/'manifest.json'; p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaises(ValueError): self.verify()

    def test_payload_modified(self):
        self.sign(); (self.bundle/'report.html').write_text('changed',encoding='utf-8')
        with self.assertRaises(ValueError): self.verify()

    def test_rehashed_forgery(self):
        self.sign(); p = self.bundle/'report.html'; p.write_bytes(b'forged')
        m = self.bundle/'manifest.json'; obj = json.loads(m.read_bytes())
        obj['files']['report.html'] = {'sha256':c.sha(p.read_bytes()),'bytes':6}
        m.write_text(json.dumps(obj),encoding='utf-8')
        self.assertEqual(c.verify(self.bundle)['integrity'],'pass')
        with self.assertRaises(ValueError): self.verify()

    def test_sign_invalid_bundle(self):
        (self.bundle/'report.html').write_text('changed',encoding='utf-8')
        with self.assertRaises(ValueError): self.sign()
        self.assertFalse(self.proof.exists())

    def test_missing_file(self):
        self.sign(); (self.bundle/'report.html').unlink()
        with self.assertRaises(ValueError): self.verify()

    def test_extra_file(self):
        self.sign(); (self.bundle/'extra').touch()
        with self.assertRaises(ValueError): self.verify()

    def test_no_overwrite(self):
        self.proof.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): self.sign()
        self.assertEqual(self.proof.read_bytes(),b'keep')

    def test_detached_only(self):
        with self.assertRaises(ValueError): t.sign(self.bundle,self.key,self.bundle/'report.sig')

    def test_wrong_algorithm(self):
        with self.assertRaises(ValueError): t.sign(self.bundle,ec.generate_private_key(ec.SECP256R1()),self.proof)

    def test_encrypted_pem(self):
        p = self.root/'key.pem'; p.write_bytes(self.key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(b'fixture-only')))
        loaded = t.load_key(p,private=True,password=b'fixture-only')
        t.sign(self.bundle,loaded,self.proof)
        self.assertEqual(self.verify()['authentication'],'pass')
        with self.assertRaises(ValueError): t.load_key(p,private=True,password=b'wrong')

    def test_unencrypted_rejected(self):
        p = self.root/'key.pem'; p.write_bytes(self.key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        with self.assertRaises(ValueError): t.load_key(p,private=True,password=b'fixture-only')

    def test_public_key_cli(self):
        self.sign(); p = self.root/'public.pem'; p.write_bytes(self.public.public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
        self.assertEqual(t.main(['verify',str(self.bundle),'--public-key',str(p),'--signature',str(self.proof)]),0)

    def test_no_noninteractive_password(self):
        with patch.object(t.sys.stdin,'isatty',return_value=False),patch.object(t.getpass,'getpass') as prompt:
            self.assertEqual(t.main(['sign',str(self.bundle),'--private-key','key.pem','--signature',str(self.proof)]),2)
            prompt.assert_not_called()

    def test_domain_separation(self):
        raw = (self.bundle/'manifest.json').read_bytes(); self.proof.write_bytes(self.key.sign(raw))
        with self.assertRaises(ValueError): self.verify()

    def test_signed_bad_gate(self):
        m = self.bundle/'manifest.json'; obj = json.loads(m.read_bytes()); obj['gate'] = 'pass'; raw = json.dumps(obj).encode(); m.write_bytes(raw)
        self.proof.write_bytes(self.key.sign(t.DOMAIN+raw))
        with self.assertRaises(ValueError): self.verify()
