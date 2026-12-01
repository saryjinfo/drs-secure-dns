"""AlmaLinux pilot tests. All service operations are mocked."""
import contextlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core import production_alma as alma
from core.production_transaction import snapshot

BIND_TEXT = '''// original resolver
options {
    listen-on port 53 { 127.0.0.1; };
    listen-on-v6 port 53 { ::1; };
    recursion yes;
    dnssec-validation yes;
    directory "/var/named";
};
include "/etc/named.rfc1912.zones";
'''
APACHE_TEXT = '''<IfModule mod_ssl.c>
    <VirtualHost *:443>
        ServerName dns.example.test
        Include /etc/letsencrypt/options-ssl-apache.conf
        SSLEngine on
    </VirtualHost>
</IfModule>
'''
HOST = 'dns.example.test'


class AlmaCandidateTests(unittest.TestCase):
    def test_platform_isolation(self):
        self.assertTrue(alma.supported({'id': 'almalinux', 'version': '10.2'}))
        self.assertFalse(alma.supported({'id': 'debian', 'version': '13'}))
        self.assertFalse(alma.supported({'id': 'almalinux', 'version': '9.7'}))

    def test_bind_preserves_baseline(self):
        out = alma.render_bind(BIND_TEXT)
        self.assertIn('include "/etc/named.rfc1912.zones";', out)
        self.assertIn('dnssec-validation yes;', out)
        self.assertIn('listen-on port 853 tls drs_tls { 127.0.0.1; };', out)
        self.assertIn('listen-on-v6 port 853 tls drs_tls { ::1; };', out)
        self.assertIn('listen-on port 18080 tls none http default', out)
        with self.assertRaises(RuntimeError):
            alma.render_bind(out)

    def test_unsafe_bind_rejected(self):
        for text in (BIND_TEXT.replace('127.0.0.1', 'any'),
                     BIND_TEXT.replace('dnssec-validation yes', 'dnssec-validation no'),
                     BIND_TEXT.replace('recursion yes', 'recursion no')):
            with self.assertRaises(RuntimeError):
                alma.render_bind(text)

    def test_apache_peer_restriction(self):
        out = alma.render_apache(APACHE_TEXT, HOST)
        self.assertIn('Require ip 127.0.0.1 ::1', out)
        self.assertIn('CONN_REMOTE_ADDR', out)
        self.assertIn('ProxyPass "/dns-query"', out)
        with self.assertRaises(RuntimeError):
            alma.render_apache(out, HOST)

    def test_active_vhost_discovery(self):
        output = '         port 443 namevhost dns.example.test (/etc/httpd/conf.d/dns.example.test.conf:2)\n'
        with patch.object(alma, 'run', return_value=output):
            self.assertEqual(alma.apache_target(HOST), Path('/etc/httpd/conf.d/dns.example.test.conf'))
        with patch.object(alma, 'run', return_value=output * 2):
            with self.assertRaises(RuntimeError):
                alma.apache_target(HOST)

    def test_listener_ownership_and_scope(self):
        lines = '\n'.join(f'{proto} LISTEN 0 10 {addr}:53 *:* users:(("named",pid=42,fd=1))'
                          for proto in ('tcp', 'udp') for addr in ('127.0.0.1', '[::1]'))
        with patch.object(alma, 'run', side_effect=['42', lines]):
            alma.listeners()
        for bad in (lines.replace('127.0.0.1', '0.0.0.0'), lines.replace('pid=42', 'pid=43')):
            with patch.object(alma, 'run', side_effect=['42', bad]):
                with self.assertRaises(RuntimeError):
                    alma.listeners()


@unittest.skipUnless(os.geteuid() == 0, 'Root journal ownership required')
class AlmaJournalTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.bind = self.base / 'named.conf'
        self.apache_dir = self.base / 'httpd'
        self.apache_dir.mkdir()
        self.apache = self.apache_dir / 'dns.conf'
        self.tls = self.base / 'tls'
        self.cert, self.key = self.tls / 'fullchain.pem', self.tls / 'privkey.pem'
        self.state = self.base / 'state'
        self.state.mkdir(mode=0o700)
        self.bind.write_text(BIND_TEXT)
        self.bind.chmod(0o640)
        os.chown(self.bind, 0, 123)
        self.apache.write_text(APACHE_TEXT)
        self.apache.chmod(0o644)
        self.originals = [snapshot(self.bind), snapshot(self.apache)]
        self.source = SimpleNamespace(certificate='cert-source', private_key='key-source',
                                      certificate_identity=(), private_key_identity=())
        self.stack.enter_context(patch.multiple(alma, BIND=self.bind, APACHE=self.apache_dir,
            TLS=self.tls, CERT=self.cert, KEY=self.key))
        self.stack.enter_context(patch.object(alma.locking, 'PRODUCTION_STATE', str(self.state)))
        self.stack.enter_context(patch.object(alma.locking, 'production_lock', side_effect=contextlib.nullcontext))
        for name in ('baseline', 'baseline_dns', 'listeners', 'reload_services', 'run'):
            self.stack.enter_context(patch.object(alma, name))
        self.stack.enter_context(patch.object(alma, 'apache_target', return_value=self.apache))
        self.stack.enter_context(patch.object(alma, 'prepare_certificate', return_value=self.source))
        self.stack.enter_context(patch.object(alma, 'read_verified_source', side_effect=lambda path, _: path.encode()))
        self.stack.enter_context(patch.object(alma.grp, 'getgrnam', return_value=SimpleNamespace(gr_gid=123)))
        self.stack.enter_context(patch('core.production_installer.confirm_installation', return_value=True))
        self.verify = self.stack.enter_context(patch.object(alma, 'verify_installation', return_value=0))

    def restored(self):
        self.assertEqual([snapshot(self.bind), snapshot(self.apache)], self.originals)
        self.assertFalse(self.tls.exists())
        self.assertEqual(alma.state(alma.journal_path()), b'RECOVERED')

    def test_install_rollback_reinstall(self):
        self.assertEqual(alma.install(HOST), 0)
        self.assertEqual(alma.state(alma.journal_path()), b'COMMITTED')
        self.assertEqual(snapshot(self.bind).gid, 123)
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o640)
        self.assertNotIn(b'key-source', (alma.journal_path() / 'tls.json').read_bytes())
        self.assertEqual(alma.install(HOST), 0)
        alma.recover(alma.journal_path())
        self.restored()
        self.assertEqual(alma.install(HOST), 0)
        self.assertEqual(len(list(self.state.glob('alma-recovered-*'))), 1)
        alma.recover(alma.journal_path())
        self.restored()

    def test_failed_install_restores_baseline(self):
        self.verify.return_value = 1
        self.assertEqual(alma.install(HOST), 1)
        self.restored()

    def test_modified_file_blocks_recovery(self):
        self.assertEqual(alma.install(HOST), 0)
        self.apache.write_text('external change')
        current_bind = snapshot(self.bind)
        with self.assertRaisesRegex(RuntimeError, 'External change'):
            alma.recover(alma.journal_path())
        self.assertEqual(snapshot(self.bind), current_bind)
        self.assertTrue(self.key.exists())

    def test_manual_adoption_uses_live_group(self):
        backup = self.base / 'legacy-backup'
        backup.mkdir(mode=0o700)
        for original in self.originals:
            path = backup / original.path.name
            path.write_bytes(original.data)
            path.chmod(original.mode)
        bind, apache = alma.legacy_candidates(BIND_TEXT, APACHE_TEXT)
        self.bind.write_bytes(bind)
        self.apache.write_bytes(apache)
        self.tls.mkdir(mode=0o750)
        os.chown(self.tls, 0, 123)
        for path, data in ((self.cert, b'cert-source'), (self.key, b'key-source')):
            path.write_bytes(data)
            path.chmod(0o640)
            os.chown(path, 0, 123)
        with patch.object(alma, 'safe_backup', return_value=backup), \
             patch.object(alma.sys.stdin, 'isatty', return_value=True), patch('builtins.input', return_value='ADOPT'):
            self.assertEqual(alma.install(HOST, adopt_backup=backup), 0)
        alma.reload_services.assert_not_called()
        alma.recover(alma.journal_path())
        self.restored()

    def test_unknown_legacy_backup_refused(self):
        backup = self.base / 'legacy-backup'
        backup.mkdir(mode=0o700)
        for original in self.originals:
            path = backup / original.path.name
            path.write_bytes(original.data)
            path.chmod(original.mode)
        self.tls.mkdir(mode=0o750)
        os.chown(self.tls, 0, 123)
        for path, data in ((self.cert, b'cert-source'), (self.key, b'key-source')):
            path.write_bytes(data)
            path.chmod(0o640)
            os.chown(path, 0, 123)
        with patch.object(alma, 'safe_backup', return_value=backup):
            self.assertEqual(alma.install(HOST, adopt_backup=backup), 1)
        self.assertFalse(alma.journal_path().exists())
        self.assertEqual([snapshot(self.bind), snapshot(self.apache)], self.originals)


if __name__ == '__main__':
    unittest.main()
