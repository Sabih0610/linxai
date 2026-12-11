"""Isolated voice capture/decoder, supervised by the unprivileged caller.

One-shot:  python -I -m voice.worker --model DIR [--duration N]   prints one JSON transcript.
Serving:   python -I -m voice.worker --model DIR --serve           loads the model once, then
answers one JSON line per request ({"duration": N}) until stdin closes. The microphone is
opened only while a request is being captured.
"""
import argparse
import json
import sys
from operations.supervised import SupervisedLinuxAdapter

REPLY_NOTE = 'none; preview/confirmation and OS policy still required'


def request_duration(line):
    if len(line) > 256:
        raise ValueError('Request too long')
    request = json.loads(line)
    if not isinstance(request, dict) or set(request) != {'duration'}:
        raise ValueError('Request must be {"duration": seconds}')
    duration = request['duration']
    if type(duration) is not int or not 1 <= duration <= 15:
        raise ValueError('Voice duration must be 1-15 seconds')
    return duration


def serve(model_path, lines=sys.stdin, out=sys.stdout, capture=None, transcribe=None, load_model=None):
    if capture is None or transcribe is None or load_model is None:
        from .pipeline import capture, load_model, transcribe
    model = load_model(model_path)
    for line in lines:
        try:
            text = transcribe(capture(request_duration(line)), model_path, model=model)
            reply = {'text': text, 'authorization': REPLY_NOTE}
        except Exception as exc:                 # one bad request never stops the session
            reply = {'error': f'{type(exc).__name__}: {str(exc)[:200]}'}
        out.write(json.dumps(reply) + '\n')
        out.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', required=True)
    parser.add_argument('--duration', type=int, default=10)
    parser.add_argument('--serve', action='store_true')
    args = parser.parse_args(argv)
    if not SupervisedLinuxAdapter().resolve_identity().ordinary():
        raise PermissionError('Voice input requires ordinary account')
    if args.serve:
        return serve(args.model)
    from .pipeline import capture, transcribe
    text = transcribe(capture(args.duration), args.model)
    print(json.dumps({'text': text, 'authorization': REPLY_NOTE}))


if __name__ == '__main__':
    main()
