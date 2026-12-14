"""Isolated protected camera worker. No raw frames leave the process or are retained."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

# What a capture needs. These decide the result, so they live in this file, which the provider hash covers;
# security/face_preview.py only reads them to draw the progress bar.
FRAMES = 30               # camera reads per capture
GOOD_NEEDED = 20          # reads with exactly one face needed
ENROLL_WARMUP_S = 4.0     # enrollment only: at most this long to get into position; nothing in it is kept or counted
AUTH_WAIT_S = 2.5         # the check waits this long (it used to sleep) so the owner can read the directions
HOLD_FRAMES = 5           # enrollment starts counting after this many frames in a row with one face
FRAME_PAUSE_S = 0.08

# The two-direction challenge (authenticate). It is event based and self-paced: the person moves when ready and
# each movement is recognised when it happens, instead of cutting the capture into three fixed thirds (hardware
# trial 14 Dec 2026: a real owner could not hit that timing). What a movement must amount to is unchanged.
MOVE_MIN = 0.04           # face-centre shift, as a share of the picture width, that one movement must exceed (unchanged)
SETTLE_FRAMES = 4         # good frames, while holding still, that give the starting position
ROLL_FRAMES = 3           # the position is the mean of the last this many good frames, against jitter
CHALLENGE_BUDGET_S = 6.0  # the challenge reads for at most this long after the get-ready wait (monotonic clock)
MAX_READS = 40            # and for at most this many camera reads; 2.5 s wait + 6 s + start and analysis fits 15 s


class Challenge:
    """The pure two-step state machine on the face-centre x of good frames. No camera library, no clock, no I/O.

    Direction words are the camera's: 'right' means the centre's x in the raw image grows (the person's own left).
    update(centre) takes one camera read: the centre of the single face, or None for a read without exactly one
    face. A lost read never resets progress and is never counted as a good frame.

    settle  - the first SETTLE_FRAMES good frames give the starting position (the person holds still).
    step 1  - done when the mean of the last ROLL_FRAMES good frames is more than MOVE_MIN from that position in the
              first direction; the position then becomes that mean.
    step 2  - the same for the second direction from the new position.
    wrong way - in step 1, or in step 2 of a repeated direction, a rolling mean more than MOVE_MIN from the position in
              the OPPOSITE direction before the step is done fails the attempt for good. In step 2 of a reversal
              the opposite direction is simply the first movement carrying on, so there the position follows the
              furthest point reached and the person must come back MOVE_MIN from it (overshoot is not an error).
    Once both steps are done, or the attempt failed, nothing else changes the result."""
    def __init__(self, sequence):
        if not isinstance(sequence, (list, tuple)) or len(sequence) != 2 or any(turn not in ('left', 'right') for turn in sequence):
            raise ValueError('Challenge needs two directions, left or right')
        self.sign = [1 if turn == 'right' else -1 for turn in sequence]
        self.settle, self.recent, self.baseline = [], [], None
        self.step, self.wrong, self.reads, self.seen = 0, False, 0, [None, None]

    @property
    def stage(self):
        return 'wrong_way' if self.wrong else ('settle', 'step1', 'step2', 'done')[self.step]

    @property
    def satisfied(self):
        return self.step == 3 and not self.wrong

    def finished(self, good):
        """Stop reading now: both movements seen (or the attempt failed) and enough good frames for the other checks."""
        return (self.step == 3 or self.wrong) and good >= GOOD_NEEDED

    def update(self, centre):
        self.reads += 1
        if centre is None or self.wrong or self.step == 3:
            return self.stage
        self.recent = (self.recent + [float(centre)])[-ROLL_FRAMES:]
        mean = sum(self.recent) / len(self.recent)
        if self.step == 0:
            self.settle.append(float(centre))
            if len(self.settle) >= SETTLE_FRAMES:
                self.baseline, self.step = sum(self.settle) / len(self.settle), 1
            return self.stage
        index = self.step - 1
        reversal = index == 1 and self.sign[1] != self.sign[0]
        if reversal and (mean - self.baseline) * self.sign[0] > 0:
            self.baseline = mean                     # still carrying on the first movement: follow it
        moved = (mean - self.baseline) * self.sign[index]
        if moved > MOVE_MIN:
            self.seen[index], self.baseline, self.step = self.reads, mean, self.step + 1
        elif moved < -MOVE_MIN:
            self.wrong = True
        return self.stage


def evaluate(centres, sequence):
    """The challenge verdict over a list of per-read centres (None = a read without exactly one face)."""
    state = Challenge(sequence)
    for centre in centres:
        state.update(centre)
    return {'challenge': state.satisfied, 'why': None if state.satisfied else ('wrong_way' if state.wrong else 'incomplete'),
            'seen': list(state.seen), 'stage': state.stage}


def collect(read, gray_of, locate, count, observe, sleep=time.sleep, clock=time.monotonic, enroll=False, challenge=None):
    """Read the camera: a short get-ready period that keeps nothing, then the counted reads.

    Enrollment, and a check with no challenge object, read exactly FRAMES times. With a Challenge the reads go on
    until it is finished(), CHALLENGE_BUDGET_S has passed or MAX_READS reads were made, whichever is first.

    observe(phase, step, good, count, box, gray) only feeds the display preview. It cannot change a
    result: every exception it raises is swallowed, nothing it returns is used, and it is called
    after the frame was judged (and after the challenge saw it). Returns (frames, faces, centres, boxes)
    exactly as the capture always produced them."""
    frames, faces, centres, boxes = [], [], [], []
    def show(*args):
        try:
            observe(*args)
        except Exception:
            pass
    warm_end, steady = clock() + (ENROLL_WARMUP_S if enroll else AUTH_WAIT_S), 0
    while clock() < warm_end:
        ok, frame = read()
        if ok:
            gray = gray_of(frame)
            face, centre, box = locate(gray)
            show("warmup", 0, 0, count(), box, gray)
            steady = steady + 1 if face is not None else 0
            if enroll and steady >= HOLD_FRAMES:
                break
        sleep(FRAME_PAUSE_S)
    capture_end = clock() + CHALLENGE_BUDGET_S
    for step in range(FRAMES if challenge is None else MAX_READS):
        if challenge is not None and clock() >= capture_end:break
        ok, frame = read()
        if not ok:break
        gray = gray_of(frame)
        face, centre, box = locate(gray)
        if face is not None:faces.append(face);centres.append(centre);frames.append(gray);boxes.append(box)
        if challenge is not None:challenge.update(centre if face is not None else None)
        show("capture", step, len(faces), count(), box, gray)
        if challenge is not None and challenge.finished(len(faces)):break
        sleep(FRAME_PAUSE_S)
    show("analyse", FRAMES, len(faces), 0, None, None)
    return frames, faces, centres, boxes


def main():
    if os.getuid()!=0 or os.geteuid()!=0:raise PermissionError('Protected root camera worker required')
    raw=sys.stdin.buffer.read(8193)
    if len(raw)>8192:raise ValueError('Camera request bound')
    request=json.loads(raw)
    if set(request)!={'mode','uid','camera','nonce','sequence'} or type(request['uid']) is not int or request['uid']<=0 or type(request['camera']) is not int or not 0<=request['camera']<=15:raise ValueError('Invalid bounded capture request')
    from operations import ipc
    from security import face_preview
    ipc.request_id(request['nonce'])
    if request['mode'] not in {'enroll','authenticate','revoke'} or not isinstance(request['sequence'],list) or (request['mode']=='authenticate' and (len(request['sequence'])!=2 or any(turn not in {'left','right'} for turn in request['sequence']))) or (request['mode']!='authenticate' and request['sequence']!=[]):raise ValueError('Invalid camera mode/challenge')
    from operations.supervised import SupervisedLinuxAdapter
    parent=Path('/var/lib/linxai-face');SupervisedLinuxAdapter()._directories(parent,0,private_leaf=True)
    import fcntl
    lock=os.open(parent/'camera.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    template=parent/(str(request['uid'])+'.yml')
    def safe_template():
        info=template.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077 or info.st_nlink!=1 or info.st_size>8*1024*1024:raise PermissionError('Unsafe account template')
        return hashlib.sha256(template.read_bytes()).hexdigest()
    if request['mode']=='revoke':
        if template.exists():safe_template();template.unlink()
        print(json.dumps({'uid':request['uid'],'enrolled':False}));return
    import cv2,numpy as np
    from executor.face_auth import FaceAuthEngine,CASCADE_PATH,AUTH_CONFIDENCE_THRESHOLD
    class Bound(FaceAuthEngine):
        def _load_template(self):pass  # Never consult the historical per-home template.
        def locate(self,gray):
            found=self.cascade.detectMultiScale(gray,1.1,5,minSize=(60,60))
            self.seen=len(found)            # display only: the preview says "only one face" from this
            if len(found)!=1:return None,None,None
            x,y,w,h=found[0]
            return cv2.resize(gray[y:y+h,x:x+w],(100,100)),float(x+w/2)/gray.shape[1],(int(x),int(y),int(w),int(h))
    auth=Bound();auth.seen=0;enroll=request['mode']=='enroll'
    digest=None if enroll else safe_template()
    if not enroll:auth.recognizer.read(str(template))
    camera=cv2.VideoCapture(request['camera']);camera.set(cv2.CAP_PROP_FRAME_WIDTH,640);camera.set(cv2.CAP_PROP_FRAME_HEIGHT,480)
    if not camera.isOpened():raise RuntimeError(face_preview.CAMERA_MARKER)
    sender=face_preview.Sender();sender.open()    # best effort; with no reader the capture below is the same
    challenge=None if enroll else Challenge(request['sequence'])
    def observe(phase,step,good,count,box,gray):
        good,step=min(good,FRAMES),min(step,FRAMES)   # the display format counts to FRAMES; a check may read more
        if gray is None:
            sender.send({'k':'checking','phase':phase,'g':good,'i':step,'f':0,'t':-1},force=True);return
        key,turn=face_preview.hint_for(request['mode'],phase,step,count,box,gray.shape[1],challenge.stage if challenge else None)
        header={'k':key,'phase':phase,'g':good,'i':step,'f':min(count,9),'t':-1 if turn is None else turn}
        if sender.sock is None or time.monotonic()-sender.last<face_preview.SEND_INTERVAL:return
        small=cv2.flip(cv2.resize(gray,(face_preview.MAX_WIDTH,face_preview.MAX_HEIGHT),interpolation=cv2.INTER_AREA),1)
        done,jpeg=cv2.imencode('.jpg',small,[cv2.IMWRITE_JPEG_QUALITY,45])
        if not done:return
        if box is not None:header['box']=list(face_preview.preview_box(box,gray.shape[1],gray.shape[0])[0])
        header['w'],header['h']=face_preview.MAX_WIDTH,face_preview.MAX_HEIGHT
        sender.send(header,jpeg.tobytes())
    try:
        # The get-ready wait is 2.5 s, spent reading and showing the camera, so the owner can read the directions.
        # The challenge then reads for at most CHALLENGE_BUDGET_S, self-paced (see Challenge); with the worker's start and
        # the analysis that stays inside the 15 s capture deadline (about 0.15 s per read measured on the lab VM).
        frames,faces,centres,boxes=collect(lambda:camera.read(),lambda frame:cv2.cvtColor(cv2.resize(frame,(640,480)),cv2.COLOR_BGR2GRAY),
                                           auth.locate,lambda:auth.seen,observe,enroll=enroll,challenge=challenge)
    finally:camera.release();sender.close()
    from security import face_liveness
    # The provider hash covers every liveness source, so changed code needs a new enrollment and qualification.
    provider='opencv-lbph-flow-direction-face-parallax-v4:'+cv2.__version__+':'+hashlib.sha256(Path(__file__).read_bytes()+Path(sys.modules['executor.face_auth'].__file__).read_bytes()+Path(face_liveness.__file__).read_bytes()).hexdigest()
    if len(faces)<GOOD_NEEDED:raise RuntimeError(face_preview.TOO_FEW_FORMAT.format(good=len(faces),total=FRAMES))
    if enroll:
        auth.recognizer.train(faces,np.array([0]*len(faces)))
        temporary=parent/(str(request['uid'])+'.pending.yml')
        if os.path.lexists(temporary):raise FileExistsError('Previous enrollment requires review')
        os.umask(0o077);auth.recognizer.save(str(temporary))
        info=temporary.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077 or info.st_nlink!=1:raise PermissionError('Unsafe temporary template')
        if template.exists():safe_template()
        os.replace(temporary,template)
        print(json.dumps({'uid':request['uid'],'enrolled':True,'template_sha256':safe_template(),'provider':provider}));return
    live,flow=auth._check_liveness(frames)
    # Parallax is measured on the detected face only: the still room behind a moved photo must not count.
    planar,parallax=face_liveness.verdict(face_liveness.track(frames,cv2,boxes))
    live=live and not planar          # a flat photo or screen moved as one plane is not live
    scores=[auth.recognizer.predict(face) for face in faces]
    match=sum(1 for label,score in scores if label==0 and score<=AUTH_CONFIDENCE_THRESHOLD)>=len(scores)*0.8
    verdict=evaluate(centres,request['sequence'])      # the same good-frame centres the live guidance followed
    print(json.dumps({'uid':request['uid'],'nonce':request['nonce'],'template_sha256':digest,'provider':provider,
                      'match':bool(match),'live':bool(live),'planar':bool(planar),'parallax':parallax,'challenge':bool(verdict['challenge']),'challenge_why':verdict['why'],'origin':'actual_camera'}))
