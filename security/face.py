"""Protected account/operation-bound camera mechanism with trusted password fallback."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import threading
import time
from uuid import uuid4

from operations import ipc
from operations.broker import RootAudit
from operations.service import Identity
from operations.store import Store
from operations.supervised import SupervisedLinuxAdapter
from security import face_preview

REQUIRED_CASES={'owner_live','wrong_user','photo_replay','video_replay','missing_camera'}


class CameraProcess:
    real=True
    def __init__(self,uid,camera):self.uid,self.camera=uid,camera
    def run(self,mode,nonce,sequence):
        uid=self.uid
        class Runner(SupervisedLinuxAdapter):
            def resolve_identity(self):
                if os.getuid()!=0 or os.geteuid()!=0:raise PermissionError('Protected capture context required')
                import pwd
                return Identity(uid,uid,pwd.getpwuid(uid).pw_name)
        payload={'mode':mode,'uid':uid,'camera':self.camera,'nonce':nonce,'sequence':sequence}
        argv=('/usr/bin/python3','-I','-B','/usr/lib/linxai-trusted/broker_entry.py','face-capture')
        result=Runner()._run(str(uuid4()),argv,json.dumps(payload).encode(),15)
        if result.error or result.returncode!=0 or len(result.stdout)>8192:
            code,good=face_preview.classify_capture_error(result.error,result.stderr)   # only fixed markers; never shown raw
            raise face_preview.CaptureFailed(code,good)
        return json.loads(result.stdout)


class FaceAuthority:
    def __init__(self,config,store,camera):
        if set(config)!={'owner_uid','camera_index','primary_enabled'} or type(config['owner_uid']) is not int or config['owner_uid']<=0 or type(config['camera_index']) is not int or not 0<=config['camera_index']<=15 or type(config['primary_enabled']) is not bool:
            raise ValueError('Invalid root-owned face configuration')
        self.config,self.store,self.camera=config,store,camera
        self.capture_lock,self.state_lock=threading.Lock(),threading.RLock()
        self.pending=None
        self.next_attempt=0.0
        # Display-only live preview (security/face_preview.py). Nothing below reads it to decide a result.
        self.preview=face_preview.PreviewSlot()
        self.preview_peer=lambda pid,uid:False     # fail closed until the service installs the session check
    def profile(self):return self.store.get('face_profile',str(self.config['owner_uid']))
    def qualified(self,profile):
        qualification=self.store.get('face_qualification',str(self.config['owner_uid']))
        return bool(profile and profile.get("enrolled") is True and qualification and qualification.get('origin')=='actual_device_suite'
                    and qualification.get('template_sha256')==profile.get('template_sha256')
                    and qualification.get('provider')==profile.get('provider')
                    and time.time()<qualification.get('expires',0)<=time.time()+86401
                    and set(qualification.get('cases',{}))==REQUIRED_CASES
                    and all(value is True for value in qualification['cases'].values()))
    def status(self):
        profile=self.profile()
        return {'uid':self.config['owner_uid'],'enrolled':bool(profile and profile.get('enrolled')),
                'qualified':self.qualified(profile),'primary_enabled':self.config['primary_enabled'],
                'profile':profile,'pending':self.pending,'password_fallback':'trusted polkit; credentials never enter this process'}
    def frame(self,after,pid,uid):
        """The owner's window reads the display preview. Only the configured owner, only from an active local
        session, and what is returned is the latest frame plus plain guidance; no score, threshold or template."""
        if uid!=self.config['owner_uid'] or not self.preview_peer(pid,uid):raise PermissionError('Preview is for the account owner at the local screen')
        reply=self.preview.snapshot(after)
        profile=self.profile()
        reply.update({'enrolled':bool(profile and profile.get('enrolled')),'qualified':self.qualified(profile),'primary_enabled':self.config['primary_enabled']})
        return reply
    def preview_open(self,sequence,label):
        """Root-only (kernel-verified uid 0 in handle): open the display slot for a capture the root qualification
        runs itself, so the owner's window shows the picture and the guidance. Display only. A capture of the
        service's own that is running is never replaced, and the slot expires on its own after CAPTURE_WINDOW."""
        if not isinstance(sequence,list) or len(sequence)!=2 or any(turn not in ('left','right') for turn in sequence):raise ValueError('Two directions required')
        if not isinstance(label,str) or not label or not label.isprintable():raise ValueError('Printable label required')
        if self.capture_lock.locked() or self.preview.snapshot().get('active'):raise RuntimeError('A capture is already running')
        self.preview.begin('authenticate',sequence,label)
        return {'opened':True}
    def preview_close(self,reason=None):
        """Close the slot opened by preview_open. `reason` is None, 'approved' or one of the plain failure codes."""
        if reason is not None and reason!='approved' and reason not in face_preview.REASONS:raise ValueError('Unknown reason')
        if self.capture_lock.locked():return {'closed':False}      # never end a capture of the service's own
        outcome=None if reason is None else ({'kind':'approved','reason':None,'good':None,'total':face_preview.FRAMES,'text':'Face accepted.'} if reason=='approved' else face_preview.failure(reason))
        self.preview.end(outcome)
        return {'closed':True}
    def enroll(self,uid,operation_id):
        if uid!=self.config['owner_uid']:raise PermissionError('Wrong enrollment account')
        ipc.request_id(operation_id)
        with self.capture_lock:
            self.preview.begin('enroll')
            try:
                result=self.camera.run('enroll',str(uuid4()),[])
                if result.get('enrolled') is not True or result.get('uid')!=uid:raise RuntimeError('Enrollment not captured for requested OS account')
            except Exception as exc:
                self.preview.end(face_preview.exception_outcome(exc));raise
            finally:self.preview.end()      # no picture outlives the capture, whatever happened
            profile={'uid':uid,'enrolled':True,'template_sha256':result['template_sha256'],'provider':result['provider'],
                     'operation_id':operation_id,'origin':'actual_camera' if self.camera.real else 'simulated'}
            self.store.put('face_qualification',str(uid),{'origin':'invalidated_by_enrollment_or_revocation'})
            self.store.put('face_profile',str(uid),profile)
            self.preview.end({'kind':'enrolled','reason':None,'good':None,'total':face_preview.FRAMES,'text':'Face recorded.'})
            return profile
    def revoke(self,uid,operation_id):
        if uid!=self.config['owner_uid']:raise PermissionError('Wrong revocation account')
        with self.capture_lock:
            result=self.camera.run('revoke',str(uuid4()),[])
            profile={'uid':uid,'enrolled':False,'operation_id':ipc.request_id(operation_id),'origin':'actual_camera' if self.camera.real else 'simulated'}
            self.store.put('face_qualification',str(uid),{'origin':'invalidated_by_enrollment_or_revocation'})
            self.store.put('face_profile',str(uid),profile)
            self.preview.note({'kind':'deleted','reason':None,'good':None,'total':face_preview.FRAMES,'text':'Your recorded face was deleted.'})
            return profile
    def authenticate(self,uid,operation_id,digest,nonce,label):
        if uid!=self.config['owner_uid'] or not re.fullmatch('[0-9a-f]{64}',digest):raise PermissionError('Wrong account or operation digest')
        ipc.request_id(operation_id);ipc.request_id(nonce)
        # The label is what the owner reads while turning their head: one printable line.
        if not isinstance(label,str) or not label or not label.isprintable():raise ValueError('Printable approval label required')
        profile=self.profile()
        if not self.config['primary_enabled'] or not self.qualified(profile):return {'authorized':False,'reason':'password_required; face not natively qualified'}
        with self.state_lock:
            if time.monotonic()<self.next_attempt:return {'authorized':False,'reason':'rate_limited; password_required'}
            self.next_attempt=time.monotonic()+10
        if hasattr(self.store,'retire'):self.store.retire('face_nonce',lambda old:True,high=900,keep=600)   # nonces are single-use and short-lived
        self.store.put('face_nonce',nonce,{'uid':uid,'operation_id':operation_id,'digest':digest},replace=False,limit=1000)
        if not self.capture_lock.acquire(blocking=False):return {'authorized':False,'reason':'camera_busy; password_required'}
        try:
            import secrets
            sequence=[secrets.choice(('left','right')) for _ in range(2)]
            self.pending={'uid':uid,'operation_id':operation_id,'label':label[:256],'nonce':nonce,'sequence':sequence,'expires':time.time()+15,
                          'you_turn':[face_preview.person_side(turn) for turn in sequence]}   # the person's own sides, for the screen
            self.preview.begin('authenticate',sequence,label)
            try:result=self.camera.run('authenticate',nonce,sequence)
            except Exception as exc:
                self.preview.end(face_preview.exception_outcome(exc));raise
            authorized=(self.camera.real and result.get('uid')==uid and result.get('nonce')==nonce
                        and result.get('match') is True and result.get('live') is True and result.get('challenge') is True
                        and result.get('template_sha256')==profile['template_sha256'] and result.get('provider')==profile['provider'])
            why=None if authorized else face_preview.reason_from_result(result,profile) if self.camera.real else 'unavailable'
            self.preview.end({'kind':'approved','reason':None,'good':None,'total':face_preview.FRAMES,'text':'Face accepted.'} if authorized
                             else face_preview.failure(why or 'unavailable'))
            return {'authorized':bool(authorized),'uid':uid,'operation_id':operation_id,'digest':digest,'nonce':nonce,
                    'expires_ns':time.monotonic_ns()+2_000_000_000,'origin':'actual_camera' if self.camera.real else 'simulated'}
        finally:
            self.pending=None;self.preview.end();self.capture_lock.release()


class FaceClient:
    def call(self,method,**fields):
        path=Path('/run/linxai-face/control.sock')
        SupervisedLinuxAdapter()._directories(path.parent,0)
        info=path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=0:raise PermissionError('Untrusted face mechanism')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(20);sock.connect(str(path))
            if ipc.credentials(sock)[1]!=0:raise PermissionError('Face peer is not root')
            ipc.send(sock,{'version':1,'method':method,**fields});value=ipc.receive(sock,timeout=20)
        if value.get('status')!='ok':raise PermissionError('Face mechanism refused; password required')
        return value['result']
    def authorize(self,peer,operation):
        from operations.broker import approval_target
        from operations.service import fingerprint
        nonce=str(uuid4());digest=fingerprint(operation)
        # Same words as the OS password prompt: the action and its exact target, not the action alone.
        label=f'{operation.prepared.contract.identifier} on {approval_target(operation.prepared,peer.uid)}'
        proof=self.call('authenticate',actor_uid=peer.uid,operation_id=operation.operation_id,digest=digest,nonce=nonce,label=label)
        return (proof.get('authorized') is True and proof.get('origin')=='actual_camera' and proof.get('uid')==peer.uid
                and proof.get('operation_id')==operation.operation_id and proof.get('digest')==digest and proof.get('nonce')==nonce
                and type(proof.get('expires_ns')) is int and time.monotonic_ns()<proof['expires_ns']<=time.monotonic_ns()+3_000_000_000)


def local_active_session(peer,runner,operation_id,cgroup=None):
    """True only when the peer is in an active, local login session of its own account.

    The OS password prompt has this rule (the polkit actions are allow_active only); the face
    path had none, so a request from an SSH session could start a camera challenge. The session
    is read from the kernel's cgroup path, as sd_pid_get_session reads it. A process of the
    account's own user manager (a user unit such as the agent) has no session and is judged by
    the account's display session, as polkit judges it. Anything unreadable, unexpected or
    failed is False, and the caller then uses the password path."""
    try:
        text=Path(f'/proc/{int(peer.pid)}/cgroup').read_text() if cgroup is None else cgroup
        paths=dict(line.split(':',2)[1:] for line in text.splitlines() if line.count(':')>=2)
        uid=int(peer.uid)
        place=re.fullmatch(rf'/user\.slice/user-{uid}\.slice/(?:session-([A-Za-z0-9]{{1,32}})\.scope|user@{uid}\.service)(?:/.*)?',
                           paths.get('name=systemd',paths.get('','')))
        if not place:return False
        runner._trusted_executable('/usr/bin/loginctl')
        def show(*query):
            result=runner._run(operation_id,('/usr/bin/loginctl',*query),b'',3)
            if result.error or result.returncode!=0:raise RuntimeError('Login session query failed')
            return dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
        session=place.group(1) or show('show-user',str(uid),'--property=Display').get('Display','')
        if not re.fullmatch('[A-Za-z0-9]{1,32}',session):return False
        return show('show-session',session,'--property=Active','--property=Remote','--property=State','--property=User',
                    '--property=Class')=={'Active':'yes','Remote':'no','State':'active','User':str(uid),'Class':'user'}
    except Exception:return False


def session_gate(ttl=5.0,clock=time.monotonic):
    """preview_peer for the service: the caller must be in an active, local login session of its own account
    (or its user manager), the rule the password prompt and the face check already follow. An SSH login of the
    owner is refused, so the camera picture is not streamed to a remote session. Cached briefly per process
    and cgroup, because each check asks logind."""
    import types
    cache={}
    def allowed(pid,uid):
        try:cgroup=Path(f'/proc/{int(pid)}/cgroup').read_text()
        except Exception:return False
        key,now=(int(pid),int(uid),cgroup),clock()
        hit=cache.get(key)
        if hit and now-hit[0]<ttl:return hit[1]
        class Runner(SupervisedLinuxAdapter):
            def resolve_identity(self):
                import pwd
                return Identity(uid,uid,pwd.getpwuid(uid).pw_name)
        value=local_active_session(types.SimpleNamespace(pid=pid,uid=uid),Runner(),str(uuid4()),cgroup=cgroup)
        if len(cache)>=64:cache.clear()
        cache[key]=(now,value)
        return value
    return allowed


def handle(authority,uid,request,audit,pid=None):
    fields={'status':set(),'frame':{'after'},'preview':{'actor_uid'},'preview_open':{'actor_uid','sequence','label'},'preview_close':{'actor_uid','reason'},'enroll':{'actor_uid','parameters','operation_id'},
            'revoke':{'actor_uid','parameters','operation_id'},'authenticate':{'actor_uid','operation_id','digest','nonce','label'}}
    method=request.get('method')
    if type(request.get('version')) is not int or request['version']!=1 or method not in fields or set(request)!={'version','method'}|fields[method]:raise ValueError('Unsupported face request')
    if uid not in {0,authority.config['owner_uid']}:raise PermissionError('Wrong face peer')
    if method=='status':return authority.status()
    if method=='frame':
        if type(request['after']) is not int or request['after']<0:raise ValueError('Invalid preview position')
        return authority.frame(request['after'],pid,uid)     # owner uid only (root is refused inside), never audited
    if uid!=0 or request['actor_uid']!=authority.config['owner_uid']:raise PermissionError('Only authenticated root mechanism may request account operations')
    if method=='preview':return authority.status()
    if method=='preview_open':return authority.preview_open(request['sequence'],request['label'])
    if method=='preview_close':return authority.preview_close(request['reason'])
    if method=='authenticate':return authority.authenticate(request['actor_uid'],request['operation_id'],request['digest'],request['nonce'],request['label'])
    if request['parameters']!={}:raise ValueError('No client biometric/identity fields accepted')
    operation_id=ipc.request_id(request['operation_id'])
    audit.append({'operation_id':operation_id,'phase':'face','status':'starting','fingerprint':'','details':{'method':method,'uid':request['actor_uid']}})
    value=authority.enroll(request['actor_uid'],operation_id) if method=='enroll' else authority.revoke(request['actor_uid'],operation_id)
    audit.append({'operation_id':operation_id,'phase':'face','status':'completed','fingerprint':'','details':{'method':method,'uid':request['actor_uid']}})
    return value


def serve(conn,authority,audit,refusals):
    """One accepted connection. A refused peer or request leaves a bounded root audit line."""
    stage,seen='peer',None
    with conn:
        try:
            conn.settimeout(3);seen=ipc.credentials(conn);uid=seen[1]
            if uid not in {0,authority.config['owner_uid']}:raise PermissionError('Wrong face peer')
            stage='request'
            value=handle(authority,uid,ipc.receive(conn,timeout=3),audit,seen[0])
            stage='reply'
            ipc.send(conn,{'status':'ok','result':value})
        except Exception as exc:
            refusals.record(stage,type(exc).__name__,seen)
            try:ipc.send(conn,{'status':'error','reason':type(exc).__name__})
            except Exception:pass


def main():
    from broker_entry import verify_bundle
    from operations.broker import Refusals
    verify_bundle(Path(__file__).absolute().parent.parent)
    path=Path('/etc/linxai/face.json');system=SupervisedLinuxAdapter();system._directories(path.parent,0)
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise PermissionError('Unsafe face configuration')
    config=json.loads(path.read_text());store=Store('/var/lib/linxai-face/state.sqlite',uid=0)
    authority=FaceAuthority(config,store,CameraProcess(config['owner_uid'],config['camera_index']))
    authority.preview_peer=session_gate()
    audit=RootAudit('/var/lib/linxai-face/audit.jsonl',module='face');slots=threading.BoundedSemaphore(4)
    refusals=Refusals(audit)
    socket_path=Path('/run/linxai-face/control.sock');system._directories(socket_path.parent,0)
    import fcntl
    lock=os.open(socket_path.parent/'face.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if os.path.lexists(socket_path):
        info=socket_path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=0:raise PermissionError('Unknown face socket')
        socket_path.unlink()
    try:face_preview.listen(authority.preview,str(socket_path.parent))     # root-only datagrams from the capture worker; display only
    except Exception:pass          # no preview is not a reason to stop the face service; captures run the same without one
    def serve_one(conn):
        try:serve(conn,authority,audit,refusals)
        finally:slots.release()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(socket_path));socket_path.chmod(0o666);server.listen(8)
        try:
            while True:
                conn,_=server.accept()
                if slots.acquire(blocking=False):threading.Thread(target=serve_one,args=(conn,),daemon=True).start()
                else:conn.close()
        finally:socket_path.unlink(missing_ok=True);os.close(lock)
