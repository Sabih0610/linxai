"""Explicit protected native camera/spoof trials. Never part of ordinary setup."""
import json
from pathlib import Path
import time
from uuid import uuid4

from operations.store import Store
from operations.supervised import SupervisedLinuxAdapter
from .face import CameraProcess, FaceClient, REQUIRED_CASES
from . import face_preview


class Preview:
    """The owner's live picture during a trial, through root-only control-socket methods of the face service.
    Display only and best effort: with no service slot, no desktop or any error the trial runs exactly the same,
    blind. close() is always safe to call and is called in a finally; the slot also expires on its own after 30 s."""
    def __init__(self, uid, call=None):
        self.uid, self.call, self.opened = uid, call if call is not None else FaceClient().call, False
    def open(self, sequence, label):
        try:
            self.call('preview_open', actor_uid=self.uid, sequence=list(sequence), label=label)
            self.opened = True
        except Exception:
            self.opened = False
    def close(self, reason=None):
        if not self.opened:return
        self.opened = False
        try:
            self.call('preview_close', actor_uid=self.uid, reason=reason)
        except Exception:
            pass


def run_case(case, camera, uid, profile, sequence, preview, say=print):
    """One camera trial. Returns (passed, observation). Pass/fail is exactly as before: the owner must be accepted,
    every other case must not be, and a broken provider proves nothing. It also says why a trial was rejected."""
    say('Move your head slowly sideways, keeping your face to the camera: to your '+' and then to your '.join(face_preview.person_side(turn) for turn in sequence)
        +'. Hold still and look at the camera first; the check ends as soon as both movements are seen.')
    preview.open(sequence, 'Camera qualification: '+case)
    shown = None
    try:
        result = camera.run('authenticate', str(uuid4()), sequence)
        bound = result.get('uid') == uid and result.get('provider') == profile['provider'] and result.get('template_sha256') == profile['template_sha256']
        accepted = bound and all(result.get(field) is True for field in ('match', 'live', 'challenge'))
        why = None if accepted else (face_preview.reason_from_result(result, profile) if bound else 'record_again' if result.get('uid') == uid else 'unavailable')
        shown = 'approved' if accepted else why
        say('  Result: '+('accepted.' if accepted else 'rejected'+('' if case == 'owner_live' else ' (which is what this case needs)')+'. '+face_preview.REASONS[why].format(good=0, total=face_preview.FRAMES)))
        return bool(bound and (accepted if case == 'owner_live' else not accepted)), result
    except Exception as exc:
        code = exc.code if isinstance(exc, face_preview.CaptureFailed) else 'unavailable'
        shown = code
        say('  Result: could not complete. '+face_preview.REASONS[code].format(good=exc.good if getattr(exc, 'good', None) is not None else 0, total=face_preview.FRAMES))
        return False, {'error': type(exc).__name__}     # Broken provider is not evidence that a spoof was rejected.
    finally:
        preview.close(shown)


def main():
    from broker_entry import verify_bundle
    verify_bundle(Path(__file__).absolute().parent.parent)
    system=SupervisedLinuxAdapter()
    config_path=Path('/etc/linxai/face.json')
    system._directories(config_path.parent,0)
    import stat
    info=config_path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
        raise PermissionError('Untrusted face configuration')
    config=json.loads(config_path.read_text())
    store=Store('/var/lib/linxai-face/state.sqlite',uid=0)
    uid=config['owner_uid'];profile=store.get('face_profile',str(uid))
    if not profile or profile.get('origin')!='actual_camera' or profile.get('enrolled') is not True:
        raise PermissionError('Actual protected account enrollment required')
    print('Controlled lab only. Present each labelled person/physical spoof when prompted. '
          'Labels are operator observations; no automated biometric assurance claim.',flush=True)
    cases={};observations={}
    # Each trial performs real camera capture; no caller-supplied authorized boolean.
    for case in ('owner_live','wrong_user','photo_replay','video_replay'):
        input('Present '+case+'; press Enter when ready: ')
        import secrets
        sequence=[secrets.choice(('left','right')) for _ in range(2)]
        cases[case],observations[case]=run_case(case,CameraProcess(uid,config['camera_index']),uid,profile,sequence,Preview(uid),lambda text:print(text,flush=True))
    input('Disconnect/disable the lab camera physically, then press Enter: ')
    try:
        CameraProcess(uid,config['camera_index']).run('authenticate',str(uuid4()),['left','right'])
        cases['missing_camera']=False
    except Exception as exc:
        cases['missing_camera']=True;observations['missing_camera']={'error':type(exc).__name__}
    record={'origin':'actual_device_suite','uid':uid,'template_sha256':profile['template_sha256'],
            'provider':profile['provider'],'cases':cases,'observations':observations,'created':time.time(),
            'expires':time.time()+86400,'limitation':'Single labelled lab trial per case; not biometric assurance or certification'}
    store.put('face_qualification',str(uid),record)
    print(json.dumps(record,indent=2))
    raise SystemExit(0 if set(cases)==REQUIRED_CASES and all(cases.values()) else 2)
