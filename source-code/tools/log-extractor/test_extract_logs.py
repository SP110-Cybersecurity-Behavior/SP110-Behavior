"""Small, inline synthetic fixtures; no VM, credentials or dependencies required."""
import contextlib
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import extract_logs as app


START = app.timestamp('2020-01-01T00:00:00Z')
END = START + 600


def rules():
    return '\n'.join(
        f'-a always,exit -F arch={arch} {body} -F auid=1001 -F key={key}'
        for arch in ('b64', 'b32')
        for body, key in (
            ('-S execve,execveat', 'sp110_exec'),
            ('-S all -F dir=/srv/lab/ -F perm=rwa', 'sp110_file')))


def context():
    return dict(host_id='lab', boot_id='test-boot', boot_epoch=str(START-100),
                accounts={'root': 0, 'alice': 1001, 'bob': 1002},
                audit_monitored_uids=[1001], exec_key='sp110_exec', file_key='sp110_file',
                audit_rules=rules().splitlines())


def auth(message, program='sshd[10]', time='2020-01-01T00:00:01Z', host='lab'):
    return f'{time} {host} {program}: {message}'


def audit(serial=1, seconds=1, **changes):
    fields = dict(arch='c000003e', syscall='59', success='yes', exit='0',
                  auid='1001', uid='0', euid='0', exe='"/usr/bin/echo"', key='"sp110_exec"')
    fields.update(changes)
    return f'type=SYSCALL msg=audit({START+seconds}:{serial}): ' + ' '.join(f'{k}={v}' for k, v in fields.items())


def records(lines, source):
    return [(line, dict(source=source, file=f'{source}.log', line=i)) for i, line in enumerate(lines, 1)]


def extract(auth_lines=(), audit_lines=(), **options):
    ctx = options.pop('context', context())
    return app.extract(records(auth_lines, 'auth'), records(audit_lines, 'audit'),
                       ctx, ['alice', 'bob'], START, END, **options)


class IdentityAndCountingTests(unittest.TestCase):
    def test_same_user_window_and_original_login_uid(self):
        rows, detail = extract([
            auth('Accepted password for alice from 192.0.2.1 port 22 ssh2'),
            auth('Accepted password for bob from 192.0.2.2 port 23 ssh2'),
        ], [audit(), audit(2, 301)])
        self.assertEqual([(r['username'], r['execution_count']) for r in rows],
                         [('alice', 1), ('bob', None), ('alice', 1), ('bob', None)])
        self.assertEqual([r['ssh_login_success'] for r in rows], [1, 1, 0, 0])
        self.assertEqual(detail['counts']['audit_events_used'], 2)
        self.assertEqual(rows[0]['user_id'], 1001)  # euid=0 must not become actor=root.

    def test_auth_types_do_not_double_count_sudo_or_sessions(self):
        messages = [
            auth('Accepted publickey for alice from 192.0.2.1 port 22 ssh2'),
            auth('Failed password for alice from 192.0.2.1 port 22 ssh2'),
            auth('Failed password for invalid user alice from 192.0.2.1 port 22 ssh2'),
            auth('pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)'),
            auth('pam_unix(sshd:session): session closed for user alice'),
            auth('alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id', 'sudo'),
            auth('pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1001)', 'sudo'),
            auth('alice : (command continued) USER=root ; COMMAND=long-argument', 'sudo'),
            auth('alice : command not allowed ; USER=root ; COMMAND=/usr/bin/id', 'sudo'),
            auth('pam_unix(cron:session): session opened for user alice(uid=1001)', 'CRON[11]'),
        ]
        rows, detail = extract(messages)
        self.assertEqual([rows[0][name] for name in app.AUTH_FIELDS], [1, 1, 1, 1])
        self.assertEqual(detail['counts']['auth_records_used'], 4)
        self.assertEqual(detail['excluded_counts']['invalid_target_account'], 1)

    def test_exact_fractional_boundary_and_timezone(self):
        rows, _ = extract([
            auth('Accepted password for alice from 192.0.2.1 port 22 ssh2', time='2019-12-31T19:04:59.999999-05:00'),
            auth('Accepted password for alice from 192.0.2.1 port 22 ssh2', time='2020-01-01T00:05:00Z'),
            auth('Accepted password for alice from 192.0.2.1 port 22 ssh2', time='2020-01-01T00:10:00Z'),
        ], [audit(1, app.Decimal('299.999999')), audit(2, 300), audit(3, 600)])
        self.assertEqual([r['ssh_login_success'] for r in rows], [1, 0, 1, 0])
        self.assertEqual([rows[i]['execution_count'] for i in (0, 2)], [1, 1])

    def test_multi_record_event_is_counted_once(self):
        rows, detail = extract(audit_lines=[audit(),
            f'type=EXECVE msg=audit({START+1}:1): argc=1 a0="echo"',
            f'type=PATH msg=audit({START+1}:1): item=0 name="/usr/bin/echo"',
            f'type=EOE msg=audit({START+1}:1):'])
        self.assertEqual(rows[0]['execution_count'], 1)
        self.assertEqual(detail['counts']['audit_record_lines_scanned'], 4)

    def test_duplicate_rotated_records_are_removed(self):
        a = auth('Accepted password for alice from 192.0.2.1 port 22 ssh2')
        rows, detail = extract([a, a], [audit(), audit()])
        self.assertEqual(rows[0]['ssh_login_success'], 1)
        self.assertEqual(rows[0]['execution_count'], 1)
        self.assertEqual(detail['excluded_counts']['duplicate_auth_record'], 1)
        self.assertEqual(detail['excluded_counts']['duplicate_audit_event'], 1)

    def test_conflicting_audit_event_fails(self):
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            extract(audit_lines=[audit(), audit(exe='"/usr/bin/id"')])

    def test_enriched_uid_name_disagreement_fails(self):
        with self.assertRaisesRegex(ValueError, 'UID/name'):
            extract(audit_lines=[audit()+'\x1dAUID="bob" UID="root"'])
        with self.assertRaisesRegex(ValueError, 'UID/name'):
            extract([auth('pam_unix(sshd:session): session opened for user alice(uid=1002) by (uid=0)')])

    def test_other_host_or_unset_actor_is_not_merged(self):
        rows, detail = extract([
            auth('Accepted password for alice from 192.0.2.1 port 22 ssh2', host='other')
        ], ['node=other '+audit(), audit(2, auid='4294967295'), audit(3, auid='0')])
        self.assertEqual(rows[0]['execution_count'], 0)
        self.assertEqual(rows[0]['ssh_login_success'], 0)
        self.assertEqual(detail['excluded_counts']['foreign_audit_node'], 1)
        self.assertEqual(detail['excluded_counts']['unset_audit_login_uid'], 1)

    def test_missing_or_unverified_sources_stay_null(self):
        rows, _ = extract(auth_available=False)
        self.assertIsNone(rows[0]['ssh_login_success'])
        self.assertEqual(rows[0]['execution_count'], 0)
        self.assertIsNone(rows[1]['execution_count'])
        self.assertEqual(rows[1]['audit_source_status'], 'scope_unverified')
        rows, _ = extract(audit_available=False)
        self.assertTrue(all(r['audit_source_status']=='missing' for r in rows))
        self.assertTrue(all(r['file_event_count'] is None for r in rows))

    def test_file_execution_failures_and_unique_executables(self):
        rows, _ = extract(audit_lines=[
            audit(1), audit(2, exe='2f7573722f62696e2f6563686f'),
            audit(3, success='no', exit='-13'),
            audit(4, syscall='257', key='"sp110_file"'),
            audit(5, syscall='87', key='"sp110_file"', success='no', exit='-1'),
            audit(6, arch='40000003', syscall='358'),
        ])
        self.assertEqual([rows[0][name] for name in app.AUDIT_FIELDS], [4, 1, 1, 2, 1, 1, 2, 2])

    def test_unsupported_or_inconsistent_selected_syscall_fails(self):
        for change in ({'arch':'c00000b7'}, {'success':'yes', 'exit':'-13'}, {'success':'no', 'exit':'0'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                extract(audit_lines=[audit(**change)])

    def test_ambiguous_user_mapping_fails(self):
        ctx = context(); ctx['accounts']['alias'] = 1001
        with self.assertRaisesRegex(ValueError, 'aliases'):
            extract(context=ctx)


class ScopeAndInputTests(unittest.TestCase):
    def test_rule_scope_requires_complete_project_rules(self):
        self.assertEqual(app.covered_uids(rules(), context()['accounts'], 'sp110_exec', 'sp110_file'), [1001])
        alternatives = [
            rules().replace('arch=b32', 'arch=b64'),
            rules().replace('-S all', '-S openat'),
            rules().replace('-F perm=rwa', '-F perm=rw'),
            rules().replace('-F auid=1001', '-F auid>=1000'),
            rules().replace('-F auid=1001', '-F auid=1001 -F euid=0'),
            rules().replace('-F auid=1001', '-F auid=1001 -C uid=euid'),
            rules().replace('-F auid=1001', '-F auid=1001 -F auid=1002'),
            rules()+'\n-a never,task',
        ]
        for rule_set in alternatives:
            with self.subTest(rules=rule_set):
                self.assertEqual(app.covered_uids(rule_set, context()['accounts'], 'sp110_exec', 'sp110_file'), [])

    def test_named_auid_and_k_rule_key(self):
        text = rules().replace('auid=1001', 'auid=alice').replace('-F key=', '-k ')
        self.assertEqual(app.covered_uids(text, context()['accounts'], 'sp110_exec', 'sp110_file'), [1001])

    def test_incomplete_old_boot_or_recent_interval_fails(self):
        app.interval(START, END, START-100, END+5)
        for bounds in ((START+1, END, START-100, END+5), (START, END, START+1, END+5),
                       (START, END, START-100, END+2), (END, START, START-100, END+5)):
            with self.subTest(bounds=bounds), self.assertRaises(ValueError):
                app.interval(*bounds)

    def test_legacy_or_missing_timezone_is_rejected(self):
        for text in ('2020-01-01T00:00:01', 'Jan 01 00:00:01', '2020-13-01T00:00:01Z'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                app.timestamp(text)
        with self.assertRaises(ValueError):
            extract(['Jan 01 00:00:01 lab sshd[1]: Accepted password for alice from x port 22 ssh2'])

    def test_gzip_rotation_and_enriched_separator(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)/'audit.log'
            line = audit()+'\x1dAUID="alice" UID="root"'
            base.write_bytes((line+'\n').encode())
            (base.parent/'audit.log.1.gz').write_bytes(gzip.compress((line+'\n').encode()))
            (base.parent/'audit.log.backup').write_bytes(b'not a recognized rotation\n')
            inventory = []
            lines = list(app.read_snapshot(app.source_files(base), 'audit', inventory, []))
            self.assertEqual(len(lines), 2)
            self.assertIn('\x1d', lines[0][0])
            self.assertEqual(inventory[0]['sha256'], hashlib.sha256(base.read_bytes()).hexdigest())
            rows, _ = app.extract([], lines, context(), ['alice'], START, END)
            self.assertEqual(rows[0]['execution_count'], 1)

    def test_partial_line_and_decompression_limit_fail(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'audit.log'
            path.write_bytes(b'partial')
            with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                list(app.read_snapshot([path], 'audit', [], []))
            zipped = Path(folder)/'audit.log.1.gz'
            zipped.write_bytes(gzip.compress(b'x'*1000+b'\n'))
            with patch.object(app, 'LIMIT', 100), self.assertRaisesRegex(ValueError, 'Decompressed'):
                list(app.read_snapshot([zipped], 'audit', [], []))


class CommandLineTests(unittest.TestCase):
    def test_offline_command_writes_only_two_outputs_and_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'context.json').write_text(json.dumps({'context':context()}), encoding='utf-8')
            (root/'auth.log').write_text(auth('Accepted password for alice from 192.0.2.1 port 22 ssh2')+'\n', encoding='utf-8')
            (root/'audit.log').write_text(audit()+'\n', encoding='utf-8')
            args = ['--users','alice','bob','--start',app.utc(START),'--end',app.utc(END),
                    '--auth-log',str(root/'auth.log'),'--audit-log',str(root/'audit.log'),
                    '--context',str(root/'context.json'),'--output',str(root/'output')]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(app.main(args), 0)
            self.assertEqual(sorted(p.name for p in (root/'output').iterdir()), ['features.csv','report.json'])
            report = json.loads((root/'output/report.json').read_text())
            with (root/'output/features.csv').open(newline='') as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 4)
            self.assertEqual(list(rows[0]), app.METADATA+app.FEATURES)
            self.assertEqual(rows[1]['execution_count'], '')
            self.assertEqual(report['features_sha256'], hashlib.sha256((root/'output/features.csv').read_bytes()).hexdigest())
            self.assertFalse(report['model_trained'])
            self.assertFalse(report['historical_completeness_verified'])
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                app.main(args)
            self.assertEqual(len(list((root/'output').iterdir())), 2)

    def test_bad_input_leaves_no_output_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'context.json').write_text(json.dumps({'context':context()}), encoding='utf-8')
            (root/'auth.log').write_text('bad input\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                app.main(['--users','alice','--start',app.utc(START),'--end',app.utc(END),
                          '--auth-log',str(root/'auth.log'),'--audit-log',str(root/'absent'),
                          '--context',str(root/'context.json'),'--output',str(root/'output')])
            self.assertFalse((root/'output').exists())

    def test_conflicting_cli_options_fail(self):
        cases = [
            ['--last-minutes','7'], ['--start',app.utc(START)],
            ['--start',app.utc(START),'--end',app.utc(END),'--last-minutes','30'],
            ['--exec-key','same','--file-key','same'],
        ]
        with tempfile.TemporaryDirectory() as folder:
            for options in cases:
                with self.subTest(options=options), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    app.main(['--users','alice','--output',str(Path(folder)/'new')]+options)


if __name__ == '__main__':
    unittest.main()
