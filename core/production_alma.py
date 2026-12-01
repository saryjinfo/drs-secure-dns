"""AlmaLinux 10 pilot: extend an existing active loopback BIND resolver.

Does not install RPMs or change SELinux policy. Legacy adoption requires
an explicitly supplied backup and exact matching of the known legacy layout.
Uses a platform-specific journal under the shared production lock.
"""
import grp
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import shutil
from pathlib import Path
from uuid import uuid4

from core import production_lock as locking
from core.production_transaction import Snapshot, snapshot, atomic_write, restore, sync_directory
from core.production_journal import save_backup
from core.production_recovery import load_backup
from core.production_apache import integrate_apache
from core.production_config import render_apache as debian_apache
from core.production_certificate import prepare_certificate, read_verified_source
from core.planner import validate_hostname
from core.installation_verify import verify_installation, dns_query

BIND = Path('/etc/named.conf')
APACHE = Path('/etc/httpd/conf.d')
TLS = Path('/etc/drs-dns-tls')
CERT = TLS / 'fullchain.pem'
KEY = TLS / 'privkey.pem'


def supported(system):
    return system['id'] == 'almalinux' and str(system['version']).split('.')[0] == '10'


def run(*args):
    result = subprocess.run(args, text=True, capture_output=True, timeout=60,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    if result.returncode:
        raise RuntimeError(f'{" ".join(args[:2])} failed (exit {result.returncode}): {result.stderr.strip()[:500]}')
    return result.stdout + (result.stderr if args == ('httpd', '-S') else '')


def directory(path, mode=None):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
        raise RuntimeError(f'Unsafe directory: {path}')


def baseline(validate=True):
    for path in (Path('/etc'), APACHE.parent, APACHE):
        directory(path)
    if run('getenforce').strip() != 'Disabled':
        raise RuntimeError('AlmaLinux pilot requires SELinux already disabled; policy is not changed')
    run('rpm', '-q', 'bind', 'bind-utils', 'httpd', 'mod_ssl', 'mod_http2', 'curl', 'openssl')
    for name in ('named', 'httpd'):
        run('systemctl', 'is-active', '--quiet', name)
    if not validate:
        return
    run('named-checkconf')
    run('httpd', '-t')
    run('rndc', 'status')
    modules = run('httpd', '-M')
    for name in ('ssl_module', 'proxy_module', 'proxy_http2_module', 'authz_host_module'):
        if not re.search(r'\b' + name + r'\b', modules):
            raise RuntimeError(f'Missing Apache module: {name}')


def listeners(installed=False):
    pid = run('systemctl', 'show', '-p', 'MainPID', '--value', 'named.service').strip()
    if not pid.isdigit() or int(pid) <= 0:
        raise RuntimeError('No active named PID')
    output = run('ss', '-H', '-lntup', '( sport = :53 or sport = :853 or sport = :18080 )')
    found = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 7 or not re.search(r'\(\("named",pid=' + pid + r'(?:,|\))', line):
            raise RuntimeError('Unexpected DNS socket owner')
        addr, port = parts[4].rsplit(':', 1)
        addr = addr.strip('[]')
        if addr not in ('127.0.0.1', '::1'):
            raise RuntimeError('Non-loopback DNS listener detected')
        found.add((parts[0], addr, port))
    expected = {(proto, addr, '53') for proto in ('tcp', 'udp') for addr in ('127.0.0.1', '::1')}
    if installed:
        expected |= {('tcp', '127.0.0.1', '853'), ('tcp', '::1', '853'), ('tcp', '127.0.0.1', '18080')}
    if found != expected:
        raise RuntimeError('Unexpected DNS listener set')


def render_bind(original):
    # Conservative subset: only the standard, explicitly loopback-only layout.
    active = re.sub(r'/\*.*?\*/|//[^\n]*', '', original, flags=re.S)
    if re.search(r'\b(?:drs_tls|18080|853)\b', active):
        raise RuntimeError('Existing encrypted DNS configuration requires review')
    if len(re.findall(r'\blisten-on(?:-v6)?\s', active)) != 2:
        raise RuntimeError('Unsupported BIND listener layout')
    if not re.search(r'\brecursion\s+yes\s*;', active) or not re.search(r'\bdnssec-validation\s+(?:yes|auto)\s*;', active):
        raise RuntimeError('Recursive DNSSEC baseline required')
    for family, address, addition in (
        ('listen-on', '127.0.0.1', 'listen-on port 853 tls drs_tls { 127.0.0.1; };\n    listen-on port 18080 tls none http default { 127.0.0.1; };'),
        ('listen-on-v6', '::1', 'listen-on-v6 port 853 tls drs_tls { ::1; };'),
    ):
        pattern = r'(?m)^([ \t]*' + family + r'\s+port\s+53\s*\{\s*' + re.escape(address) + r'\s*;\s*\}\s*;)'
        if len(re.findall(pattern, active)) != 1 or len(re.findall(pattern, original)) != 1:
            raise RuntimeError('Unsupported BIND loopback configuration')
        original = re.sub(pattern, lambda m: m[0] + '\n    ' + addition, original, count=1)
    return ('// BEGIN DRS SECURE DNS\n'
            'tls drs_tls {\n'
            f'    cert-file "{CERT}";\n    key-file "{KEY}";\n'
            '    protocols { TLSv1.3; };\n};\n// END DRS SECURE DNS\n\n' + original)


def apache_target(host):
    matches = re.findall(r'(?m)^\s*(?:port 443 namevhost|\*:443)\s+' + re.escape(host)
                         + r'\s+\((/etc/httpd/conf\.d/[A-Za-z0-9_.-]+\.conf):[0-9]+\)',
                         run('httpd', '-S'))
    if len(matches) != 1:
        raise RuntimeError('Unique active HTTPS VirtualHost required')
    return Path(matches[0])


def render_apache(original, host):
    candidate = integrate_apache(original, host)
    if candidate == original:
        raise RuntimeError('Unmanaged Apache integration')
    block = debian_apache()
    replacement = block.replace('        Require ip 127.0.0.1 ::1',
        '        AuthMerging Off\n'
        '        <RequireAll>\n'
        '            Require ip 127.0.0.1 ::1\n'
        "            Require expr \"%{CONN_REMOTE_ADDR} == '127.0.0.1' || %{CONN_REMOTE_ADDR} == '::1'\"\n"
        '        </RequireAll>')
    return candidate.replace(block, replacement, 1)


def legacy_candidates(bind, apache):
    """Exact output of the earlier unjournaled integration, not a generic importer."""
    ipv4 = 'listen-on port 53 { 127.0.0.1; };'
    ipv6 = 'listen-on-v6 port 53 { ::1; };'
    if bind.count(ipv4) != 1 or bind.count(ipv6) != 1 or apache.count('</VirtualHost>') != 1:
        raise RuntimeError('Unsupported legacy backup layout')
    bind = ('\n' + f'tls drs_tls {{\n    cert-file "{CERT}";\n    key-file "{KEY}";\n'
            '    protocols { TLSv1.3; };\n};\n\n' + bind)
    bind = bind.replace(ipv4, ipv4 + '\n    listen-on port 853 tls drs_tls { 127.0.0.1; };\n    listen-on port 18080 tls none http default { 127.0.0.1; };', 1)
    bind = bind.replace(ipv6, ipv6 + '\n    listen-on-v6 port 853 tls drs_tls { ::1; };', 1)
    apache = apache.replace('</VirtualHost>', '\n        # BEGIN DRS SECURE DNS\n'
        '        ProxyRequests Off\n        ProxyPreserveHost Off\n\n'
        '        <LocationMatch "^/dns-query(?:/.*)?$">\n'
        '            AuthMerging Off\n            Require ip 127.0.0.1 ::1\n'
        '        </LocationMatch>\n\n'
        '        ProxyPass "/dns-query" "h2c://127.0.0.1:18080/dns-query"\n'
        '        # END DRS SECURE DNS\n\n    </VirtualHost>', 1)
    return bind.encode(), apache.encode()


def original_from_backup(current, backup):
    saved = snapshot(backup / current.path.name)
    if not saved.exists or saved.mode != current.mode or not saved.data:
        raise RuntimeError('Missing or incompatible original backup')
    # The legacy writer preserved the live inode ownership, whereas copy2
    # did not preserve the owner/group of the backup. Retain the live metadata.
    return Snapshot(current.path, True, saved.data, current.mode, current.uid, current.gid)


def safe_backup(path):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise RuntimeError('Absolute backup directory required')
    for parent in reversed(path.parents):
        directory(parent)
    directory(path, 0o700)
    return path


def tls_metadata(item):
    return {'sha256': hashlib.sha256(item.data).hexdigest(),
            'mode': item.mode, 'uid': item.uid, 'gid': item.gid}


def tls_record(journal, expected):
    # Persist only hashes and metadata, not copies of private key material.
    data = {str(item.path): tls_metadata(item) for item in expected}
    atomic_write(journal / 'tls.json', json.dumps(data, sort_keys=True).encode(), 0o600, 0, 0)


def record_journal(journal, host, target, originals, expected, tls_expected, phase):
    staging = Path(tempfile.mkdtemp(prefix='.alma-staging-', dir=journal.parent))
    try:
        for sub in ('original', 'expected'):
            (staging / sub).mkdir(mode=0o700)
        for old, new in zip(originals, expected):
            save_backup(staging / 'original', old)
            save_backup(staging / 'expected', new)
        tls_record(staging, tls_expected)
        for name, value in (('hostname', host), ('apache-target', str(target))):
            atomic_write(staging / name, value.encode(), 0o600, 0, 0)
        marker(staging, phase)
        sync_directory(staging)
        if os.path.lexists(journal):
            if state(journal) != b'RECOVERED':
                raise RuntimeError('Previous journal not recovered')
            journal.rename(journal.parent / ('alma-recovered-' + uuid4().hex))
            sync_directory(journal.parent)
        staging.rename(journal)
        sync_directory(journal.parent)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def journal_path():
    return Path(locking.PRODUCTION_STATE) / 'alma-transaction'


def marker(journal, state):
    atomic_write(journal / 'state', state.encode(), 0o600, 0, 0)


def state(journal):
    directory(journal, 0o700)
    item = snapshot(journal / 'state')
    if not item.exists or item.mode != 0o600 or item.data not in (b'READY', b'COMMITTED', b'RECOVERED'):
        raise RuntimeError('Incomplete journal; manual review required')
    return item.data


def reload_services():
    pid = run('systemctl', 'show', '-p', 'MainPID', '--value', 'named.service').strip()
    run('named-checkconf')
    run('runuser', '-u', 'named', '--', 'test', '-r', str(BIND))
    run('httpd', '-t')
    run('rndc', 'reconfig')
    run('systemctl', 'reload', 'httpd')
    for name in ('named', 'httpd'):
        run('systemctl', 'is-active', '--quiet', name)
    if run('systemctl', 'show', '-p', 'MainPID', '--value', 'named.service').strip() != pid:
        raise RuntimeError('Original named process changed')


def baseline_dns():
    for addr in ('127.0.0.1', '::1'):
        if not dns_query(['@' + addr], 'se.', 'DNSKEY', 'NOERROR', ad=True):
            raise RuntimeError('Original DNSSEC resolver verification failed')


def recover(journal):
    current_state = state(journal)
    if current_state == b'RECOVERED':
        return
    validate_hostname(snapshot(journal / 'hostname').data.decode())
    target = Path(snapshot(journal / 'apache-target').data.decode())
    if target.parent != APACHE or not re.fullmatch(r'[A-Za-z0-9_.-]+\.conf', target.name):
        raise RuntimeError('Invalid recovery target')
    targets = (BIND, target)
    for sub in ('original', 'expected'):
        directory(journal / sub, 0o700)
    record = snapshot(journal / 'tls.json')
    if not record.exists or record.mode != 0o600:
        raise RuntimeError('Invalid TLS journal')
    tls = json.loads(record.data)
    if set(tls) != {str(CERT), str(KEY)}:
        raise RuntimeError('Invalid TLS journal targets')
    if os.path.lexists(TLS):
        directory(TLS)
        if set(TLS.iterdir()) - {CERT, KEY}:
            raise RuntimeError('Unexpected TLS directory contents')
    pairs = [(load_backup(journal / 'original', p, targets), load_backup(journal / 'expected', p, targets)) for p in targets]
    for old, new in pairs:
        if snapshot(old.path) not in (old, new):
            raise RuntimeError(f'External change; rollback blocked: {old.path}')
    for path in (CERT, KEY):
        item = snapshot(path)
        if item.exists and tls_metadata(item) != tls[str(path)]:
            raise RuntimeError('TLS material changed; rollback blocked')
    for old, new in pairs:
        if snapshot(old.path) != old:
            restore(old, new)
    reload_services()
    listeners()
    baseline_dns()
    for path in (CERT, KEY):
        item = snapshot(path)
        if item.exists:
            if tls_metadata(item) != tls[str(path)]:
                raise RuntimeError('TLS material changed during recovery')
            path.unlink()
    if TLS.exists():
        TLS.rmdir()
        sync_directory(TLS.parent)
    marker(journal, 'RECOVERED')


def install(hostname, lineage=None, adopt_backup=None):
    from core.production_installer import confirm_installation
    try:
        if os.geteuid() != 0:
            raise RuntimeError('Root required')
        host = validate_hostname(hostname or input('DNS hostname (FQDN): '))
        with locking.production_lock():
            baseline()
            journal = journal_path()
            if os.path.lexists(journal):
                phase = state(journal)
                if phase == b'COMMITTED':
                    if adopt_backup:
                        raise RuntimeError('Deployment already has a journal')
                    if snapshot(journal / 'hostname').data.decode() != host:
                        raise RuntimeError('Existing journal belongs to another hostname')
                    target = apache_target(host)
                    if snapshot(journal / 'apache-target').data.decode() != str(target):
                        raise RuntimeError('Managed Apache target changed')
                    directory(journal / 'expected', 0o700)
                    for path in (BIND, target):
                        if snapshot(path) != load_backup(journal / 'expected', path, (BIND, target)):
                            raise RuntimeError('Managed configuration changed')
                    record = snapshot(journal / 'tls.json')
                    tls = json.loads(record.data)
                    directory(TLS, 0o750)
                    if set(TLS.iterdir()) != {CERT, KEY}:
                        raise RuntimeError('Managed TLS directory changed')
                    for path in (CERT, KEY):
                        item = snapshot(path)
                        if not item.exists or tls_metadata(item) != tls[str(path)]:
                            raise RuntimeError('Managed TLS material changed')
                    listeners(True)
                    result = verify_installation(host)
                    if result == 0:
                        print('INSTALLATION ALREADY COMPLETE; NO SYSTEM CHANGES')
                    return result
                if phase != b'RECOVERED':
                    raise RuntimeError('Recover previous transaction first')
            baseline_dns()
            target = apache_target(host)
            originals = [snapshot(p) for p in (BIND, target)]
            if not all(s.exists and s.mode in (0o600, 0o640, 0o644) for s in originals):
                raise RuntimeError('Unexpected original configuration')
            for item in originals:
                if set(os.listxattr(item.path)) - {'security.selinux'}:
                    raise RuntimeError('Extended file metadata requires review')
            source = prepare_certificate(lineage or host, host)
            gid = grp.getgrnam('named').gr_gid
            tls_expected = [Snapshot(p, True, read_verified_source(src, identity), 0o640, 0, gid) for p, src, identity in ((CERT, source.certificate, source.certificate_identity), (KEY, source.private_key, source.private_key_identity))]
            if adopt_backup:
                backup = safe_backup(adopt_backup)
                listeners(True)
                directory(TLS, 0o750)
                if TLS.stat().st_gid != gid or set(TLS.iterdir()) != {CERT, KEY}:
                    raise RuntimeError('Unexpected legacy TLS directory')
                if any(snapshot(item.path) != item for item in tls_expected):
                    raise RuntimeError('Legacy certificate differs from validated current lineage')
                old = [original_from_backup(item, backup) for item in originals]
                # Validate the baseline shape and exact correspondence with the
                # historical manual script; arbitrary backups are not imported.
                render_bind(old[0].data.decode())
                render_apache(old[1].data.decode(), host)
                if legacy_candidates(old[0].data.decode(), old[1].data.decode()) != tuple(item.data for item in originals):
                    raise RuntimeError('Backup does not match the known legacy integration')
                if verify_installation(host):
                    raise RuntimeError('Legacy deployment failed verification')
                if not sys.stdin.isatty() or input('Type ADOPT to journal the existing legacy deployment (no service changes): ').strip() != 'ADOPT':
                    return 2
                if any(snapshot(item.path) != item for item in originals + tls_expected):
                    raise RuntimeError('Legacy deployment changed during confirmation')
                record_journal(journal, host, target, old, originals, tls_expected, 'COMMITTED')
                print('LEGACY DEPLOYMENT ADOPTED; NO SERVICE CHANGES')
                return 0
            listeners()
            if os.path.lexists(TLS):
                raise RuntimeError('Existing TLS directory; supply a matching legacy backup to adopt')
            bind = render_bind(originals[0].data.decode()).encode()
            apache = render_apache(originals[1].data.decode(), host).encode()
            expected = [Snapshot(s.path, True, data, s.mode, s.uid, s.gid) for s, data in zip(originals, (bind, apache))]
            print('AlmaLinux 10 pilot: existing active BIND; packages and service state preserved')
            if not confirm_installation():
                return 2
            if any(snapshot(s.path) != s for s in originals):
                raise RuntimeError('Configuration changed during confirmation')
            listeners()
            if os.path.lexists(TLS):
                raise RuntimeError('TLS directory appeared during confirmation')
            record_journal(journal, host, target, originals, expected, tls_expected, 'READY')
            try:
                TLS.mkdir(mode=0o700)
                os.chown(TLS, 0, gid)
                TLS.chmod(0o750)
                for new in tls_expected + expected:
                    atomic_write(new.path, new.data, new.mode, new.uid, new.gid)
                for path in (CERT, KEY):
                    run('runuser', '-u', 'named', '--', 'test', '-r', str(path))
                reload_services()
                listeners(True)
                if verify_installation(host):
                    raise RuntimeError('DNS functional verification failed')
                marker(journal, 'COMMITTED')
            except BaseException as original_error:
                print('INSTALLATION FAILED:', original_error)
                try:
                    recover(journal)
                except Exception as recovery_error:
                    raise RuntimeError(f'Recovery blocked: {recovery_error}') from original_error
                print('RECOVERY_COMPLETED')
                raise
            print('INSTALLATION COMMITTED')
            return 0
    except (Exception, KeyboardInterrupt) as exc:
        print('ALMALINUX INSTALLATION FAILED:', exc)
        return 1


def rollback():
    try:
        if os.geteuid() != 0:
            raise RuntimeError('Root required')
        with locking.production_lock():
            journal = journal_path()
            if not journal.exists():
                raise RuntimeError('No AlmaLinux transaction journal; unmanaged deployment not changed')
            state(journal)
            baseline(validate=False)
            if not sys.stdin.isatty() or input('Type ROLLBACK to restore managed files and retain active BIND: ').strip() != 'ROLLBACK':
                return 2
            recover(journal)
            print('RECOVERY_COMPLETED')
            return 0
    except (Exception, KeyboardInterrupt) as exc:
        print('ALMALINUX ROLLBACK FAILED:', exc)
        return 1
