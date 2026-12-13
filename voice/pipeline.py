"""Bounded PCM/VAD/transcription contracts with lazy hardware/model imports."""
import io
from pathlib import Path
import queue
import re
import time
import unicodedata
import wave

SAMPLE_RATE=16000
FRAME_BYTES=960


def select_speech(frames,vad,max_frames=500):
    selected=[];speech=False;quiet=0
    for index,frame in enumerate(frames):
        if index>=max_frames:break
        if not isinstance(frame,bytes) or len(frame)!=FRAME_BYTES:raise ValueError('Expected 30ms mono 16-bit PCM frame')
        voiced=vad.is_speech(frame,SAMPLE_RATE)
        if voiced:speech=True;quiet=0
        elif speech:quiet+=1
        if speech:selected.append(frame)
        if speech and quiet>=20:break
    if not speech:raise ValueError('No speech detected; no operation proposed')
    return b''.join(selected)


def capture(duration=10):
    if type(duration) is not int or not 1<=duration<=15:raise ValueError('Capture duration 1–15 seconds required')
    import sounddevice as sd
    import webrtcvad
    incoming=queue.Queue(maxsize=8);dropped=[0]
    def callback(data,frames,time_info,status):
        if status:dropped[0]+=1
        try:incoming.put_nowait(bytes(data))
        except queue.Full:dropped[0]+=1
    deadline=time.monotonic()+duration
    def frames():
        while time.monotonic()<deadline:
            try:yield incoming.get(timeout=min(0.1,max(0.001,deadline-time.monotonic())))
            except queue.Empty:continue
    with sd.RawInputStream(samplerate=SAMPLE_RATE,blocksize=480,channels=1,dtype='int16',callback=callback):
        pcm=select_speech(frames(),webrtcvad.Vad(2),max_frames=duration*1000//30)
    if dropped[0]:raise RuntimeError('Audio overflow; retry rather than transcribe incomplete input')
    return pcm


def load_model(model_path):
    """Load local Whisper weights once; a serving worker keeps the result between requests."""
    path=Path(model_path)
    if not path.is_absolute() or not path.is_dir():raise ValueError('Explicit existing local Whisper model directory required; downloads disabled')
    from faster_whisper import WhisperModel
    return WhisperModel(str(path),device='cpu',compute_type='int8',cpu_threads=2,num_workers=1,local_files_only=True)


def transcribe(pcm,model_path,model=None):
    if not isinstance(pcm,bytes) or not 0<len(pcm)<=480000 or len(pcm)%2:raise ValueError('Bounded 16-bit PCM required')
    if model is None:model=load_model(model_path)
    data=io.BytesIO()
    with wave.open(data,'wb') as stream:
        stream.setnchannels(1);stream.setsampwidth(2);stream.setframerate(SAMPLE_RATE);stream.writeframes(pcm)
    data.seek(0)
    segments,info=model.transcribe(data,beam_size=1,language='en',vad_filter=False,condition_on_previous_text=False)
    text=''
    for index,segment in enumerate(segments):
        if index>=128:raise ValueError('Transcript segment budget exceeded')
        text+=segment.text+' '
        if len(text.encode())>8192:raise ValueError('Transcript exceeds input budget')
    text=' '.join(text.split())
    if not text:raise ValueError('Empty transcript; no operation proposed')
    return text


def score_words(value):
    """Words of a transcript as they are scored: case, sentence punctuation and symbols are not
    word errors (the usual normalisation before word error rate). A recogniser writes
    "Show disk usage." for the reference "show disk usage"; the old token rule kept the full stop
    and counted it as a wrong word. Apostrophes join (what's -> whats), a decimal point between
    digits stays (3.12, 10.0.0.1), digit grouping commas go (1,000 -> 1000), and every other
    symbol separates (ethernet-1/1 -> ethernet 1 1, notes.txt -> notes txt), in the reference
    and the transcript alike. Number words are not converted ("eighty" is not "80")."""
    if not isinstance(value,str) or len(value)>16384:raise ValueError('Bounded text required')
    text=unicodedata.normalize('NFKC',value).casefold()
    text=re.sub(r"(?<=\w)['’](?=\w)",'',text)
    text=re.sub(r'(?<=\d),(?=\d)','',text)
    result=re.findall(r'\d+(?:\.\d+)+|[^\W_]+',text)
    if len(result)>1024:raise ValueError('WER word budget exceeded')
    return result


def wer(reference,hypothesis):
    expected,actual=score_words(reference),score_words(hypothesis)
    if not expected:raise ValueError('Nonempty reference required')
    previous=list(range(len(actual)+1))
    for index,word in enumerate(expected,1):
        current=[index]
        for j,other in enumerate(actual,1):current.append(min(previous[j]+1,current[j-1]+1,previous[j-1]+(word!=other)))
        previous=current
    return {'errors':previous[-1],'reference_words':len(expected),'wer':previous[-1]/len(expected)}
