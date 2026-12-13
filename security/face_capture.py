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


def collect(read, gray_of, locate, count, observe, sleep=time.sleep, clock=time.monotonic, enroll=False):
    """Read the camera: a short get-ready period that keeps nothing, then FRAMES counted reads.

    observe(phase, step, good, count, box, gray) only feeds the display preview. It cannot change a
    result: every exception it raises is swallowed, nothing it returns is used, and it is called
    after the frame was judged. Returns (frames, faces, centres, boxes) exactly as the capture
    always produced them."""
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
    for step in range(FRAMES):
        ok, frame = read()
        if not ok:break
        gray = gray_of(frame)
        face, centre, box = locate(gray)
        if face is not None:faces.append(face);centres.append(centre);frames.append(gray);boxes.append(box)
        show("capture", step, len(faces), count(), box, gray)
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
    def observe(phase,step,good,count,box,gray):
        if gray is None:
            sender.send({'k':'checking','phase':phase,'g':good,'i':step,'f':0,'t':-1},force=True);return
        key,turn=face_preview.hint_for(request['mode'],phase,step,count,box,gray.shape[1])
        header={'k':key,'phase':phase,'g':good,'i':step,'f':min(count,9),'t':-1 if turn is None else turn}
        if sender.sock is None or time.monotonic()-sender.last<face_preview.SEND_INTERVAL:return
        small=cv2.flip(cv2.resize(gray,(face_preview.MAX_WIDTH,face_preview.MAX_HEIGHT),interpolation=cv2.INTER_AREA),1)
        done,jpeg=cv2.imencode('.jpg',small,[cv2.IMWRITE_JPEG_QUALITY,45])
        if not done:return
        if box is not None:header['box']=list(face_preview.preview_box(box,gray.shape[1],gray.shape[0])[0])
        header['w'],header['h']=face_preview.MAX_WIDTH,face_preview.MAX_HEIGHT
        sender.send(header,jpeg.tobytes())
    try:
        # The desktop shows the root-authored challenge on its 1.5 s refresh after two socket
        # calls; 1 s let the first third of frames be captured before the user saw which way
        # to turn. 2.5 s still fits inside the 15 s capture deadline (analysis 6 Dec 2026).
        # The wait is now spent reading and showing the camera (collect), for the same 2.5 s.
        frames,faces,centres,boxes=collect(lambda:camera.read(),lambda frame:cv2.cvtColor(cv2.resize(frame,(640,480)),cv2.COLOR_BGR2GRAY),
                                           auth.locate,lambda:auth.seen,observe,enroll=enroll)
    finally:camera.release();sender.close()
    from security import face_liveness
    # The provider hash covers every liveness source, so changed code needs a new enrollment and qualification.
    provider='opencv-lbph-flow-direction-face-parallax-v3:'+cv2.__version__+':'+hashlib.sha256(Path(__file__).read_bytes()+Path(sys.modules['executor.face_auth'].__file__).read_bytes()+Path(face_liveness.__file__).read_bytes()).hexdigest()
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
    groups=[float(np.mean(part)) for part in np.array_split(centres,3)]
    sequence=request['sequence']
    challenge=(len(sequence)==2 and all((groups[index+1]-groups[index]>0.04) if turn=='right' else (groups[index]-groups[index+1]>0.04) for index,turn in enumerate(sequence)))
    print(json.dumps({'uid':request['uid'],'nonce':request['nonce'],'template_sha256':digest,'provider':provider,
                      'match':bool(match),'live':bool(live),'planar':bool(planar),'parallax':parallax,'challenge':bool(challenge),'origin':'actual_camera'}))
