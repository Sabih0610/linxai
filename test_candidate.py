"""Candidate archive boundaries. Does not build/install or open hardware."""
import io
import tarfile
import tempfile
from pathlib import Path
import unittest
from test_dev_environment import load_script


class CandidateTests(unittest.TestCase):
    def test_secrets_generated_data_and_traversal_rejected(self):
        package=load_script('package_candidate')
        for name in ('../escape.py','/absolute.py','models/weights.bin','.env','account/id_rsa','samples/face.jpg','state.sqlite','a/.git/config','a/.venv/site.py'):
            with self.subTest(name=name),self.assertRaises(ValueError):package.safe_name(name)
    def test_nonregular_and_missing_predecessors_rejected(self):
        package=load_script('package_candidate');data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w') as archive:
            item=tarfile.TarInfo('operations/registry.py');item.type=tarfile.SYMTYPE;item.linkname='/outside';archive.addfile(item)
        with self.assertRaises(ValueError):package.sources(data.getvalue())
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w'):pass
        with self.assertRaises(ValueError):package.sources(data.getvalue())
    def test_noneditable_build_excludes_stale_build_outputs(self):
        setup=load_script('setup_dev')
        with setup.clean_build_source() as source:
            self.assertFalse((source/'build').exists())
            self.assertIn('actor_uid',(source/'operations/registry.py').read_text())
            self.assertTrue((source/'voice/pipeline.py').is_file())
            self.assertTrue((source/'security/enforce.c').is_file())
            self.assertFalse(list(source.rglob('*.egg-info')))

    def test_installed_packages_only_import_installed_local_code(self):
        # 6 Dec 2026: discovery/ was missing from the package list while ai/network_planner.py imports it
        # at module level, so an installed agent failed with ModuleNotFoundError; source runs hid it.
        # 11 Dec 2026 (CP-12): checked file by file against the real build input, because executor/ and
        # vps/ now ship only the modules named in pyproject [tool.linxai.wheel.only].
        import ast
        root=Path(__file__).resolve().parent;setup=load_script('setup_dev')
        local={path.name for path in root.iterdir() if path.is_dir() and not path.name.startswith('.') and any(path.glob('*.py'))}|{path.stem for path in root.glob('*.py')}
        def present(base,name):
            path=base.joinpath(*name.split('.'))
            return path.with_suffix('.py').is_file() or path.is_dir()
        missing=[]
        with setup.clean_build_source() as source:
            self.assertTrue((source/'discovery/device.py').is_file())
            for path in sorted(source.rglob('*.py')):
                relative=path.relative_to(source)
                for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                    if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
                    elif isinstance(node,ast.ImportFrom):
                        package='.'.join(relative.parts[:len(relative.parts)-node.level]) if node.level else ''
                        module='.'.join(part for part in (package,node.module) if part)
                        if node.level and not module:continue
                        # `from package import submodule` needs the submodule too, when the checkout has one.
                        names=[module]+[module+'.'+alias.name for alias in node.names if present(root,module+'.'+alias.name)]
                    else:continue
                    missing+=[f'{relative.as_posix()}:{node.lineno} {name}' for name in names
                              if name.split('.')[0] in local and not present(source,name)]
        # The one deliberate gap: vps/__init__.py lazily exports the legacy VPSManager (paramiko), which
        # no supported code asks for and which is not installed any more.
        self.assertEqual([entry.split(' ')[1] for entry in missing],['vps.manager'],missing)
    def test_legacy_pam_module_and_tmp_socket_are_not_shipped(self):
        # 6 Dec 2026: the June PAM module trusted a 0666 socket in /tmp and was installed as
        # `auth sufficient` for sudo; any local user binding the socket first could approve sudo.
        import tomllib
        root=Path(__file__).resolve().parent
        self.assertFalse((root/'executor/pam').exists())
        data=tomllib.loads((root/'pyproject.toml').read_text(encoding='utf-8'))['tool']['setuptools'].get('package-data',{})
        self.assertFalse([pattern for patterns in data.values() for pattern in patterns if 'pam' in pattern])
        sources=[p for p in root.glob('*.py') if not p.name.startswith('test_')]
        sources+=[p for d in ('ai','executor','operations','security','ui','voice') for p in (root/d).rglob('*.py')]
        for path in sources:
            text=path.read_text(encoding='utf-8')
            self.assertFalse('linxai_pam.sock' in text or 'pam.d/sudo' in text,str(path))
    def test_typed_remote_metadata_does_not_import_legacy_paramiko(self):
        import subprocess
        import sys
        result=subprocess.run([sys.executable,'-B','-c',"import sys;sys.modules['paramiko']=None;from vps.server_types import VPSServer;assert 'vps.manager' not in sys.modules;print('typed SSH metadata independent')"],shell=False,capture_output=True,text=True,timeout=5,cwd=Path(__file__).parent)
        self.assertEqual(result.returncode,0,result.stderr)

    def artifact_fixture(self,root,protected=b"trusted"):
        import hashlib,json,zipfile
        package=load_script('package_candidate')
        files={name:b"fixture" for name in ('AGENTS.md','uv.lock','operations/registry.py','operations/service.py','operations/broker.py','ui/desktop.py','voice/pipeline.py','docs/REQUIREMENTS_INVENTORY.md')}
        files['deployment/broker_entry.py']=b"trusted"
        package.write_tar(root/'source.tar',files)
        with zipfile.ZipFile(root/'app.whl','w') as archive:
            for name,data in files.items():
                if name.endswith('.py') and not name.startswith('deployment/'):archive.writestr(name,data)
        name='usr/lib/linxai-trusted/broker_entry.py'
        entries={name:protected,'usr/share/doc/linxai/broker-manifest.json':json.dumps({name:hashlib.sha256(protected).hexdigest()}).encode()}
        package.write_tar(root/'trusted-components.tar',entries)
        manifest={'schema':1,'commit':'f'*40,'source_files':{name:hashlib.sha256(data).hexdigest() for name,data in files.items()},
            'artifacts':{path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in root.iterdir()}}
        (root/'manifest.json').write_text(json.dumps(manifest))

    def test_changed_artifact_is_rejected_before_installation(self):
        verifier=load_script('verify_candidate')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);self.artifact_fixture(root)
            self.assertEqual(verifier.verify(root)[0]['commit'],'f'*40)
            (root/'app.whl').write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError,'hash mismatch'):verifier.verify(root)

    def test_self_consistent_protected_archive_cannot_change_committed_code(self):
        verifier=load_script('verify_candidate')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);self.artifact_fixture(root,protected=b"changed")
            with self.assertRaisesRegex(ValueError,'differs from committed source'):verifier.verify(root)

    def test_manifested_source_tar_is_deterministic(self):
        package=load_script('package_candidate')
        with tempfile.TemporaryDirectory() as directory:
            first,second=Path(directory)/'a.tar',Path(directory)/'b.tar'
            package.write_tar(first,{'b.py':b'b','a.py':b'a'})
            package.write_tar(second,{'a.py':b'a','b.py':b'b'})
            self.assertEqual(first.read_bytes(),second.read_bytes())
            with self.assertRaises(FileExistsError):package.write_tar(first,{'a.py':b'keep'})


if __name__=='__main__':unittest.main()
