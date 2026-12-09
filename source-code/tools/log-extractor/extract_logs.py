#!/usr/bin/env python3
"""Read local Ubuntu auth/audit logs; export per-user five-minute CSV features.

Python 3.11+, standard library only. No installation, rule changes or ML training.
Run --help or read the adjacent README for the intentionally limited log schema.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import csv

VERSION = 'sp110-log-extractor-0.1'
WINDOW = 300
LIMIT = 256 * 1024 * 1024
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
AUTH_FIELDS = {
    'ssh_login_success': 'Accepted SSH authentication records.',
    'ssh_login_failure_target': 'Failed SSH records targeting this known account, not actions attributed to its owner.',
    'ssh_sessions_opened': 'sshd PAM session-open records; excludes sudo/cron/systemd sessions.',
    'sudo_command_records': 'Structured sudo command records; not proof of command completion or success.',
}
AUDIT_FIELDS = {
    'execution_count': 'execve/execveat syscall events carrying the selected execution/file rule key.',
    'failed_execution_count': 'Selected execution syscalls with success=no.',
    'unique_executables': 'Distinct executable paths among successful executions.',
    'file_event_count': 'Non-execution syscall events carrying the selected file rule key.',
    'file_open_count': 'Selected open/openat/openat2/creat file events.',
    'file_change_count': 'Selected mkdir/rename/unlink/chmod family events; not every content write.',
    'failed_syscall_count': 'Selected execution/file syscall events with success=no.',
    'permission_denied_count': 'Selected failures with exit=-13 (EACCES) or -1 (EPERM); not login failures.',
}
FEATURES = list(AUTH_FIELDS) + list(AUDIT_FIELDS)
METADATA = ['window_start_utc','window_end_utc','host_id','boot_id','user_id','username',
            'auth_source_status','audit_source_status']
# Linux audit architecture IDs and syscall numbers, matching the project's
# existing x86 parser. Other architectures are explicitly rejected when selected.
SYSCALLS = {
    'c000003e': {'exec':{59,322},'open':{2,85,257,437},'change':{82,83,87,90,91,258,263,264,268,316}},
    '40000003': {'exec':{11,358},'open':{5,8,295,437},'change':{10,15,38,39,94,296,301,302,306,353}},
}
AUTH_HEADER = re.compile(r'^(\S+)\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$')
AUDIT_HEADER = re.compile(r'^(?:node=(\S+)\s+)?type=(\S+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$')


def timestamp(value: str) -> Decimal:
    """Require a real date and explicit timezone; never guess a syslog year."""
    if not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)',value):
        raise ValueError('Use ISO 8601 timestamps with an explicit timezone (for example 2026-10-25T03:35:00Z)')
    delta = datetime.fromisoformat(value.replace('Z','+00:00')).astimezone(timezone.utc)-EPOCH
    return Decimal(delta.days*86400+delta.seconds)+Decimal(delta.microseconds)/1000000


def utc(value: int | Decimal) -> str:
    return (EPOCH+timedelta(seconds=int(value))).isoformat().replace('+00:00','Z')


def interval(start, end, boot_epoch, now):
    if start >= end or start % WINDOW or end % WINDOW:
        raise ValueError('Start/end must delimit whole, nonempty UTC five-minute windows')
    if start < Decimal(str(boot_epoch)):
        raise ValueError('This extractor supports the current boot only; start is before boot')
    if end > now-3:
        raise ValueError('End must be at least three seconds in the past')


def run_readonly(args, records):
    result = subprocess.run(args,capture_output=True,text=True,encoding='utf-8',check=False,timeout=30,
                            env=dict(os.environ,LC_ALL='C',LANG='C',TZ='UTC'))
    records.append({'argv':args,'exit_code':result.returncode,'stdout':result.stdout,'stderr':result.stderr})
    if result.returncode:
        raise RuntimeError(f'Read-only command failed: {args[0]} (exit {result.returncode})')
    return result.stdout


def covered_uids(rules, accounts, exec_key, file_key):
    """Recognize this project's explicit auid rules; ambiguous scope stays null."""
    coverage = defaultdict(set)
    for line in rules.split('\n'):
        if not line.strip(): continue
        parts = shlex.split(line)
        filters, syscalls, ambiguous = {}, set(), False
        if len(parts)>1 and parts[0] in {'-a','-A'} and 'never' in parts[1].split(','):
            return []  # A global or per-event exclusion may suppress our records.
        if parts[:2] != ['-a','always,exit']: continue
        if len(parts)%2: continue
        for token,value in zip(parts[2::2],parts[3::2]):
            if token == '-F' and '=' in value:
                k,v = value.split('=',1)
                if k in filters: ambiguous=True
                filters[k]=v
            elif token == '-S': syscalls.update(value.split(','))
            elif token == '-k':
                if 'key' in filters: ambiguous=True
                filters['key']=value
            else: ambiguous=True
        if ambiguous: continue
        user = filters.get('auid','')
        uid = int(user) if user.isdecimal() else accounts.get(user)
        arch = filters.get('arch')
        if uid is None or arch not in {'b64','b32'}: continue
        # Do not misread rules restricted by euid, exe, success, etc. as covering
        # all activity for the user. Only these deliberately narrow forms count.
        if filters.get('key') == exec_key and set(filters)<= {'arch','auid','key'} and {'execve','execveat'}<=syscalls:
            coverage[uid].add(('exec',arch))
        if filters.get('key') == file_key and syscalls=={'all'} and set(filters)<= {'arch','auid','key','dir','perm'} and filters.get('dir') and set('rwa')<=set(filters.get('perm','')):
            coverage[uid].add(('file',arch))
    needed = {('exec','b64'),('exec','b32'),('file','b64'),('file','b32')}
    return sorted(uid for uid,items in coverage.items() if needed<=items)


def live_context(users, exec_key, file_key):
    if sys.platform != 'linux' or os.geteuid()!=0:
        raise PermissionError('Live extraction requires Linux root; run with sudo, or use --context for offline replay')
    import pwd
    accounts = {entry.pw_name:entry.pw_uid for entry in pwd.getpwall()}
    if any(name not in accounts for name in users): raise ValueError('Requested user does not exist on this host')
    commands = []
    rules = run_readonly(['auditctl','-l'],commands)
    status = run_readonly(['auditctl','-s'],commands)
    status_fields = dict(line.split(maxsplit=1) for line in status.splitlines() if len(line.split(maxsplit=1))==2)
    if status_fields.get('enabled') not in {'1','2'} or status_fields.get('lost')!='0' or int(status_fields.get('pid','0'))<=0:
        raise RuntimeError('Audit must be enabled, have a daemon PID and lost=0; inspect the health problem before extraction')
    sync = run_readonly(['timedatectl','show','-p','NTPSynchronized','--value'],commands).strip()
    if sync!='yes': raise RuntimeError('Clock is not reported as synchronized')
    boot_epoch = next(line.split()[1] for line in Path('/proc/stat').read_text().splitlines() if line.startswith('btime '))
    return {'host_id':socket.gethostname(),'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'boot_epoch':boot_epoch,'accounts':accounts,'audit_monitored_uids':covered_uids(rules,accounts,exec_key,file_key),
            'exec_key':exec_key,'file_key':file_key,'audit_rules':rules.splitlines(),'commands':commands,
            'observed_at_utc':datetime.now(timezone.utc).isoformat(),'identity_map':'Local account snapshot; verify event UID/name consistency; no historical rename inference.'}


def source_files(base):
    base = Path(base)
    pattern = re.compile(re.escape(base.name)+r'(?:\.\d+)?(?:\.gz)?$')
    return sorted(p for p in base.parent.glob(base.name+'*') if p.is_file() and pattern.fullmatch(p.name))


def read_snapshot(paths, source, inventory, warnings):
    """Read bounded prefixes, hash exact input bytes, and detect source rotation."""
    total = 0
    for path in paths:
        before = path.stat()
        if before.st_size+total > LIMIT: raise ValueError('Source set exceeds 256 MiB; use a smaller saved log set')
        with path.open('rb') as stream: payload = stream.read(before.st_size)
        after = path.stat()
        if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino) or after.st_size<before.st_size or len(payload)!=before.st_size:
            raise RuntimeError('Log rotation/truncation during capture; retry into a new output directory')
        if after.st_size==before.st_size and after.st_mtime_ns!=before.st_mtime_ns:
            raise RuntimeError('Source modified in place during capture')
        if after.st_size>before.st_size: warnings.append(f'{source}: source grew; only its initial byte range was read')
        digest = hashlib.sha256(payload).hexdigest()
        raw_bytes = len(payload)
        if path.suffix=='.gz':
            with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream: payload=stream.read(LIMIT+1)
        total += len(payload)
        if total>LIMIT: raise ValueError('Decompressed source exceeds 256 MiB')
        if payload and not payload.endswith(b'\n'):
            raise RuntimeError('Source ends with an incomplete line; retry after writers finish')
        inventory.append({'source':source,'path':str(path.resolve()),'bytes_read':raw_bytes,'sha256':digest,
                          'device':before.st_dev,'inode':before.st_ino,'mtime_ns':before.st_mtime_ns})
        # Do not use splitlines: ENRICHED audit records contain ASCII GS (0x1d).
        for number,line in enumerate(payload.decode('utf-8',errors='strict').split('\n'),1):
            if line: yield line,{'source':source,'file':str(path),'line':number}


def auth_record(program, message):
    if program in {'sshd','sshd-session'}:
        m = re.match(r'^(Accepted|Failed) \S+ for (invalid user )?(\S+) from \S+ port \d+(?:\s|$)',message)
        if m:
            if m[2]: return None,'invalid_target_account'
            return {'username':m[3],'uid':None,'feature':'ssh_login_success' if m[1]=='Accepted' else 'ssh_login_failure_target'},None
        m = re.match(r'^pam_unix\(sshd:session\): session opened for user ([^\s(]+)(?:\(uid=(\d+)\))?',message)
        if m: return {'username':m[1],'uid':int(m[2]) if m[2] else None,'feature':'ssh_sessions_opened'},None
    if program=='sudo':
        m = re.match(r'^\s*([^\s:]+)\s*:\s*(.*)$',message)
        if m:
            body = m[2]
            if '(command continued)' in body: return None,'sudo_continuation'
            if any(text in body.casefold() for text in ('not in sudoers','not in the sudoers','not allowed to execute','command not allowed')):
                return None,'sudo_denial_not_command'
            if re.search(r'(?:^|;\s*)USER=[^;]+;',body) and 'COMMAND=' in body:
                return {'username':m[1],'uid':None,'feature':'sudo_command_records'},None
    return None,'not_selected_auth_type'


def extract(auth_lines, audit_lines, context, users, start, end, auth_available=True, audit_available=True):
    accounts = context['accounts']
    if len(set(accounts.values()))!=len(accounts): raise ValueError('Ambiguous account aliases/UIDs')
    if len(set(users))!=len(users) or any(name not in accounts for name in users): raise ValueError('Unknown or duplicate requested users')
    requested = {accounts[name]:name for name in users}
    monitored = set(context['audit_monitored_uids'])
    values = defaultdict(Counter)
    executables = defaultdict(set)
    counts, exclusions, references = Counter(),Counter(),defaultdict(list)
    identity_conflicts = []
    auth_seen, audit_seen = set(),{}
    for line,reference in auth_lines:
        counts['auth_lines_scanned']+=1
        m = AUTH_HEADER.fullmatch(line)
        if not m: raise ValueError(f'Unsupported auth format at {reference}; expected explicit-year ISO timestamp')
        stamp = timestamp(m[1])
        if not start<=stamp<end: continue
        counts['auth_lines_in_interval']+=1
        if m[2]!=context['host_id']:
            exclusions['foreign_auth_hostname']+=1; continue
        key = (stamp,m[2],m[3],m[4],m[5])
        if key in auth_seen: exclusions['duplicate_auth_record']+=1; continue
        auth_seen.add(key)
        parsed,reason = auth_record(m[3],m[5])
        if not parsed: exclusions[reason]+=1; continue
        name = parsed['username']
        if name not in accounts: exclusions['unmapped_auth_account']+=1; continue
        uid = accounts[name]
        if parsed['uid'] is not None and parsed['uid']!=uid:
            identity_conflicts.append(reference); continue
        if uid not in requested: exclusions['unselected_auth_user']+=1; continue
        slot = (uid,int(stamp//WINDOW)*WINDOW)
        values[slot][parsed['feature']]+=1
        counts['auth_records_used']+=1
        references[slot].append(dict(reference,feature=parsed['feature']))
    for line,reference in audit_lines:
        counts['audit_record_lines_scanned']+=1
        m = AUDIT_HEADER.fullmatch(line)
        if not m: raise ValueError(f'Unsupported audit record at {reference}')
        stamp = Decimal(m[3])
        if not start<=stamp<end: continue
        counts['audit_record_lines_in_interval']+=1
        if m[2]!='SYSCALL': continue
        counts['audit_syscall_lines_in_interval']+=1
        if m[1] is not None and m[1]!=context['host_id']:
            exclusions['foreign_audit_node']+=1; continue
        body,_,enriched = m[5].partition('\x1d')
        fields = dict(token.split('=',1) for token in shlex.split(body) if '=' in token)
        interpreted = dict(token.split('=',1) for token in shlex.split(enriched) if '=' in token)
        if fields.get('key') not in {context['exec_key'],context['file_key']}:
            exclusions['outside_selected_audit_keys']+=1; continue
        event_id = (m[1],m[3]+':'+m[4])
        signature = json.dumps([fields,interpreted],sort_keys=True)
        if event_id in audit_seen:
            if audit_seen[event_id]!=signature: raise ValueError('Conflicting SYSCALL records share an audit event ID')
            exclusions['duplicate_audit_event']+=1; continue
        audit_seen[event_id]=signature
        if 'auid' not in fields: raise ValueError('Selected audit syscall has no login UID')
        uid = int(fields['auid'])
        if uid in (-1,4294967295): exclusions['unset_audit_login_uid']+=1; continue
        if uid not in requested: exclusions['unselected_audit_user']+=1; continue
        if interpreted.get('AUID') is not None and interpreted['AUID']!=requested[uid]:
            identity_conflicts.append(reference); continue
        if uid not in monitored: exclusions['audit_user_scope_unverified']+=1; continue
        arch = fields.get('arch')
        if arch not in SYSCALLS: raise ValueError('Selected audit architecture is unsupported; x86_64/i386 only')
        number = int(fields['syscall'])
        success = fields.get('success')
        status = int(fields['exit'])
        if success not in {'yes','no'} or (success=='yes' and status<0) or (success=='no' and status>=0):
            raise ValueError('Selected audit success and exit fields disagree')
        slot = (uid,int(stamp//WINDOW)*WINDOW)
        is_exec = number in SYSCALLS[arch]['exec']
        if not is_exec and fields.get('key')!=context['file_key']:
            exclusions['non_execution_under_exec_key']+=1; continue
        if is_exec:
            values[slot]['execution_count']+=1
            values[slot]['failed_execution_count']+=success=='no'
            if success=='yes':
                exe = fields.get('exe')
                if not exe: raise ValueError('Successful execution has no executable')
                # exe is sometimes hex-encoded in raw audit data.
                if not exe.startswith('/') and re.fullmatch(r'(?:[0-9a-fA-F]{2})+',exe): exe=bytes.fromhex(exe).decode('utf-8')
                executables[slot].add(exe)
        else:
            values[slot]['file_event_count']+=1
            values[slot]['file_open_count']+=number in SYSCALLS[arch]['open']
            values[slot]['file_change_count']+=number in SYSCALLS[arch]['change']
        values[slot]['failed_syscall_count']+=success=='no'
        values[slot]['permission_denied_count']+=success=='no' and status in (-13,-1)
        counts['audit_events_used']+=1
        references[slot].append(dict(reference,event_id=event_id[1],audit_node=event_id[0]))
    if identity_conflicts:
        raise ValueError(f'{len(identity_conflicts)} UID/name conflicts; refuse output until the account map is reviewed')
    rows = []
    for slot_start in range(int(start),int(end),WINDOW):
        for uid,name in requested.items():
            slot = (uid,slot_start)
            has_audit = audit_available and uid in monitored
            row = {'window_start_utc':utc(slot_start),'window_end_utc':utc(slot_start+WINDOW),
                   'host_id':context['host_id'],'boot_id':context['boot_id'],'user_id':uid,'username':name,
                   'auth_source_status':'retained_snapshot' if auth_available else 'missing',
                   'audit_source_status':'retained_snapshot_in_rule_scope' if has_audit else ('missing' if not audit_available else 'scope_unverified')}
            row.update({field:values[slot][field] if auth_available else None for field in AUTH_FIELDS})
            row.update({field:values[slot][field] if has_audit else None for field in AUDIT_FIELDS})
            row['unique_executables']=len(executables[slot]) if has_audit else None
            rows.append(row)
    return rows,{'counts':dict(counts),'excluded_counts':dict(exclusions),
                 'row_references':[{'user_id':uid,'window_start_utc':utc(stamp),'sources':refs} for (uid,stamp),refs in sorted(references.items())]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--users',nargs='+',required=True,help='Local account names to extract, e.g. sp110lab sp110admin')
    parser.add_argument('--output',type=Path,required=True,help='NEW private output directory; never overwritten')
    parser.add_argument('--last-minutes',type=int,help='Whole five-minute multiple; defaults to 30, rounded to completed windows')
    parser.add_argument('--start',help='Inclusive ISO 8601 start at a five-minute boundary')
    parser.add_argument('--end',help='Exclusive ISO 8601 end at a five-minute boundary')
    parser.add_argument('--auth-log',type=Path,default=Path('/var/log/auth.log'),help='Base auth log path; numbered/.gz rotations included')
    parser.add_argument('--audit-log',type=Path,default=Path('/var/log/audit/audit.log'),help='Base audit log path; numbered/.gz rotations included')
    parser.add_argument('--context',type=Path,help='Offline replay: prior report.json, or JSON with its context object; no host commands')
    parser.add_argument('--exec-key',default='sp110_exec',help='Execution audit rule key')
    parser.add_argument('--file-key',default='sp110_file',help='File audit rule key')
    args = parser.parse_args(argv)
    if args.output.exists(): parser.error('Output already exists; choose a new directory')
    if not args.exec_key or not args.file_key or args.exec_key==args.file_key: parser.error('Execution and file keys must be nonempty and distinct')
    if bool(args.start)!=bool(args.end) or (args.start and args.last_minutes is not None): parser.error('Use --start AND --end, or --last-minutes')
    now = timestamp(datetime.now(timezone.utc).isoformat())
    if args.start:
        start,end=timestamp(args.start),timestamp(args.end)
    else:
        minutes = args.last_minutes if args.last_minutes is not None else 30
        if minutes<=0 or minutes%5: parser.error('--last-minutes must be a positive multiple of five')
        end = (now-3)//WINDOW*WINDOW; start=end-minutes*60
    warnings,inventory=[],[]
    if args.context:
        context = json.loads(args.context.read_text(encoding='utf-8'))['context']
        if context['exec_key']!=args.exec_key or context['file_key']!=args.file_key: raise ValueError('Rule keys disagree with offline context')
        warnings.append('Offline context is user-supplied metadata: verify that it describes these input logs and this time period')
    else:
        context = live_context(args.users,args.exec_key,args.file_key)
    interval(start,end,context['boot_epoch'],now)
    auth_paths,audit_paths=source_files(args.auth_log),source_files(args.audit_log)
    if not auth_paths and not audit_paths: raise FileNotFoundError('Neither auth nor audit source files were found')
    rows,details=extract(read_snapshot(auth_paths,'auth',inventory,warnings),read_snapshot(audit_paths,'audit',inventory,warnings),
                         context,args.users,start,end,bool(auth_paths),bool(audit_paths))
    if auth_paths!=source_files(args.auth_log) or audit_paths!=source_files(args.audit_log):
        raise RuntimeError('Log file inventory changed during extraction; retry into a new output directory')
    if not args.context:
        if Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=context['boot_id']: raise RuntimeError('Boot changed during extraction')
        if run_readonly(['auditctl','-l'],context['commands']).splitlines()!=context['audit_rules']: raise RuntimeError('Audit rules changed during extraction')
        status=run_readonly(['auditctl','-s'],context['commands'])
        if not re.search(r'^lost 0$',status,re.M) or not re.search(r'^enabled [12]$',status,re.M) or not re.search(r'^pid [1-9]\d*$',status,re.M):
            raise RuntimeError('Audit health changed during extraction')
    report={'schema_version':VERSION,'created_utc':datetime.now(timezone.utc).isoformat(),'context':context,
            'start_utc':utc(start),'end_utc':utc(end),'window_seconds':WINDOW,'interval':'[start,end)',
            'users':args.users,'row_count':len(rows),'metadata_columns':METADATA,'feature_columns':FEATURES,
            'feature_definitions':dict(AUTH_FIELDS,**AUDIT_FIELDS),'input_files':inventory,'warnings':warnings,**details,
            'missing_policy':'Missing/unverified source values are null (blank CSV). Zero means no qualifying record in the retained snapshot, not proof of complete historical observation.',
            'historical_completeness_verified':False,'labels_created':False,'model_trained':False,
            'limitations':['Current boot, local Ubuntu ISO-timestamp auth logs, x86 audit SYSCALL records only.',
                'Rules must explicitly cover the requested auid for both b64/b32 execution and file audit; ambiguous coverage stays null.',
                'The current account/rule snapshots do not prove historical account/rule continuity or log retention.',
                'File events cover the configured rule directory, not every file operation on the VM.',
                'No shell-builtin history, no command-argument export, no exact auth-to-audit event/session correlation.',
                'SSH failure features describe the account being targeted, not an authenticated actor.',
                'Features and metadata share the preview CSV; select feature_columns explicitly before model input.']}
    # Do not overwrite or delete anything. Inputs have already been validated.
    args.output.mkdir(parents=True,exist_ok=False,mode=0o700)
    os.chmod(args.output,0o700)
    destination=args.output/'features.csv'
    with destination.open('x',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=METADATA+FEATURES); writer.writeheader(); writer.writerows(rows)
    os.chmod(destination,0o600)
    report['features_sha256']=hashlib.sha256(destination.read_bytes()).hexdigest()
    report_path=args.output/'report.json'
    with report_path.open('x',encoding='utf-8') as f: json.dump(report,f,indent=2,ensure_ascii=True); f.write('\n')
    os.chmod(report_path,0o600)
    print(json.dumps({'status':'EXTRACTED','rows':len(rows),'numeric_features':len(FEATURES),
                      'counts':details['counts'],'output':str(args.output),'model_trained':False},indent=2))
    return 0


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,RuntimeError,KeyError,StopIteration,subprocess.TimeoutExpired) as error:
        print(f'{type(error).__name__}: {error}',file=sys.stderr)
        raise SystemExit(1)
