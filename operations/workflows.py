"""Shared adapters for typed recipes, strict SSH peers and development devices."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .service import Observation, error_block, plain_cause
from .supervised import SupervisedLinuxAdapter
from .workflow_contracts import WORKFLOWS


def assets(path,uid):
    path=Path(path)
    if not path.exists():return '{}'
    SupervisedLinuxAdapter()._directories(path.parent,uid,private_leaf=True)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1 or info.st_mode&0o077:raise PermissionError('Private owned assets configuration required')
        data=stream.read(65537)
    if len(data)>65536:raise ValueError('Assets configuration exceeds bound')
    value=json.loads(data)
    if not isinstance(value,dict) or len(value)>32:raise ValueError('At most 32 named assets supported')
    for name,item in value.items():
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}',name) or not isinstance(item,dict):raise ValueError('Invalid named asset')
    return json.dumps(value,sort_keys=True)


# Supervisor limit for one check or verify run of the worker. Audit 11 Dec 2026 (CA-08): it was
# 15 s while the agentless workers give themselves 23 s and NETCONF connects with a 20 s timeout,
# so a slow but reachable host was killed before the worker could report its own clean error.
# The workers' budgets must stay below this value (test_fix_opscore guards it).
OBSERVE_LIMIT_S=25

# Audit 11 Dec 2026 (H-3 / RC-10): the owner saw the head of a worker traceback. For a remote
# target the worker's final error is mapped to one fixed sentence; the first match wins. The
# sentences are fixed text: device or ssh output only selects one, it is never copied into it,
# and the choice is display only. The raw text goes to the audit record as the detail.
# A ValueError is the workers' own worded refusal ("Device state changed; inspect and preview
# again") and is shown as it is, never replaced by one of these.
_REMOTE_CAUSES=(
    (r'host key verification failed|remote host identification has changed|host key does not match|no matching host key|sshunknownhosterror',
     '%s presented an SSH host key that does not match the pinned one; the connection was dropped'),
    (r'permission denied \(|authentication fail|authenticationerror|too many authentication failures',
     '%s refused the sign-in (authentication failed)'),
    (r'connection timed out','%s did not answer in time (connection timed out)'),
    (r'timed out|timeouterror|timeoutexpired|time budget exhausted|deadline exceeded','%s did not answer in time (timed out)'),
    (r'connection refused|refused the connection|connectionrefusederror','%s refused the connection (is the service running on that port?)'),
    (r'no route to host','%s cannot be reached over the network (no route to host)'),
    (r'network is unreachable','%s cannot be reached over the network (network unreachable)'),
    (r'could not resolve|name or service not known|temporary failure in name resolution','%s cannot be reached over the network (its name does not resolve)'),
    (r'unreachable|could not open socket|connection reset|connection closed','%s cannot be reached over the network'),
)


def _target(payload=None,parameters=None):
    """Display name of the remote target of a worker run, or '' for a local recipe."""
    try:
        if parameters is None:
            value=json.loads(payload)
            name=value['parameters'].get('asset') or ('A device in this batch' if value.get('assets') else '')
        else:name=getattr(parameters,'asset','') or ('A device in this batch' if hasattr(parameters,'changes_json') else '')
        return name if isinstance(name,str) else ''
    except Exception:return ''


def _failure(result,target,limit,step):
    """(one plain sentence for the owner, raw text for the audit record) for a failed worker run."""
    raw=((result.error+'\n') if result.error else '')+result.stderr[-4096:]
    if result.error=='Command deadline exceeded':
        return plain_cause('%s did not finish the %s within %d seconds (timed out)'%(target or 'The worker',step,limit)),raw
    if result.error:return plain_cause(result.error),raw
    block=error_block(result.stderr).lower()
    if target and not block.startswith('valueerror:'):
        for pattern,sentence in _REMOTE_CAUSES:
            if re.search(pattern,block):return plain_cause(sentence%target),raw
    return plain_cause(result.stderr),raw


class WorkflowSystem(SupervisedLinuxAdapter):
    def check(self,op_id,required,identity):
        args=dict(required.arguments)
        try:
            if required.identifier=='workflow_prerequisites':
                from ._workflow_program import WORKFLOW_PROGRAM
                limit=min(OBSERVE_LIMIT_S,int(args.get('timeout_s',OBSERVE_LIMIT_S)))
                result=self._run(op_id,('/usr/bin/python3','-I','-c',WORKFLOW_PROGRAM,'check'),args['payload'].encode(),limit)
                if not result.error and result.returncode==0:return Observation(op_id,required,True,'Workflow prerequisites checked',result.stdout)
                reason,detail=_failure(result,_target(payload=args['payload']),limit,'check')
                return Observation(op_id,required,False,reason,result.stdout,detail)
            if required.identifier=='remote_asset_safe':
                asset=json.loads(args['asset_json']);evidence=[]
                from vps.server_types import VPSServer
                server=VPSServer('',asset['host'],asset['port'],asset['username'],asset['key_path'])
                for name,private in ((server.key_path,True),(asset['known_hosts'],False)):
                    path=Path(name)
                    if not path.is_absolute():raise ValueError('Absolute owner-configured SSH files required')
                    self._directories(path.parent,identity.uid)
                    info=path.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_uid not in ({identity.uid} if private else {0,identity.uid}) or info.st_nlink!=1 or info.st_mode&(0o077 if private else 0o022):raise PermissionError('Unsafe SSH identity/known-hosts file')
                    evidence.append([str(path),info.st_dev,info.st_ino,info.st_mode,info.st_size,info.st_mtime_ns])
                    if not private:
                        with path.open('rb') as stream:data=stream.read(1048577)
                        if not data or len(data)>1048576:raise ValueError('Known hosts missing or exceeds bound')
                        evidence.append(hashlib.sha256(data).hexdigest())
                return Observation(op_id,required,True,'Pinned SSH peer files verified',json.dumps(evidence,sort_keys=True))
        except Exception as exc:
            # The owner reads the worded message; the class name stays in the audit detail.
            text=type(exc).__name__+': '+str(exc)[:1024]
            return Observation(op_id,required,False,str(exc)[:1024] if ' ' in str(exc) else text,'',text)
        return super().check(op_id,required,identity)

    def verify(self,op_id,required,prepared,execution,identity):
        args=dict(required.arguments)
        try:
            if required.identifier=='workflow_verified':
                argv=prepared.argv[:-1]+('verify',)
                limit=min(OBSERVE_LIMIT_S,int(args.get('timeout_s',OBSERVE_LIMIT_S)))
                result=self._run(op_id,argv,prepared.stdin,limit)
                if result.error or result.returncode!=0:
                    reason,detail=_failure(result,_target(parameters=prepared.parameters),limit,'verification')
                    return Observation(op_id,required,False,reason,'',detail)
                ok=json.loads(result.stdout).get('verified') is True
                return Observation(op_id,required,ok,'Workflow postconditions verified' if ok else 'The worker did not confirm the postcondition')
            if required.identifier=='remote_operation_verified':
                value=json.loads(execution.stdout)
                result=value['result']
                ok=type(value['uid']) is int and value['uid']==args['expected_uid'] and result['operation_id']==op_id and result['status']=='succeeded' and result['verified'] is True
                return Observation(op_id,required,ok,'Pinned peer typed operation result checked')
        except Exception as exc:return Observation(op_id,required,False,'The result could not be read or does not belong to this operation ('+type(exc).__name__+')')
        return super().verify(op_id,required,prepared,execution,identity)

    def recovery_request(self,prepared,execution):
        if prepared.contract.identifier not in {'device.interface.set','process.priority.lower','iot.point.set','device.config.set'}:return None
        value=json.loads(execution.stdout)
        return value.get('restoration') if value.get('verified') is True else None
