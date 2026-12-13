"""Explicit physical microphone + local-model WER run; never routine setup.

Single phrase:  LINXAI_TEST_HARDWARE=1 python scripts/accept_voice.py --model DIR --reference "restart nginx"
Corpus (ID 14): LINXAI_TEST_HARDWARE=1 python scripts/accept_voice.py --model DIR --corpus voice/vocabulary.json
The corpus run prompts for each phrase, keeps the model loaded between phrases, and reports
per-phrase and overall word error rate (errors / reference words), passing at <= 15 %.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
TARGET=0.15


def load_corpus(path):
    data=json.loads(Path(path).read_text(encoding='utf-8'))
    phrases=data.get('phrases') if isinstance(data,dict) else None
    if not isinstance(phrases,list) or not 1<=len(phrases)<=200 or not all(isinstance(p,str) and p.strip() and len(p)<=200 for p in phrases):
        raise ValueError('corpus needs 1-200 nonempty phrases')
    return phrases


def score_corpus(rows):
    """rows: [{"reference","transcript"} or {"reference","error"}] -> overall WER over all reference words."""
    from voice.pipeline import wer
    results,errors,words=[],0,0
    for row in rows:
        if 'error' in row:
            count=wer(row['reference'],row['reference'])['reference_words']
            results.append({**row,'errors':count,'reference_words':count,'wer':1.0})   # a failed capture is all wrong
        else:
            results.append({**row,**wer(row['reference'],row['transcript'])})
        errors+=results[-1]['errors'];words+=results[-1]['reference_words']
    overall=errors/words if words else None
    worst=sorted((r for r in results if r['wer']>0),key=lambda r:-r['wer'])[:5]
    return {'phrases':len(results),'reference_words':words,'errors':errors,'wer':overall,
            'scoring':'case, punctuation and symbols ignored; number words not converted',
            'target':TARGET,'passed':overall is not None and overall<=TARGET,
            'failed_captures':sum('error' in r for r in results),
            'worst':[{'reference':r['reference'],'heard':r.get('transcript',r.get('error')),'wer':round(r['wer'],3)} for r in worst],
            'results':results}


def run_corpus(model,phrases,ask=input,listen=None):
    if listen is None:
        from voice.client import listen
    rows=[]
    for index,phrase in enumerate(phrases,1):
        ask(f'[{index}/{len(phrases)}] press Enter, then say: "{phrase}" ')
        started=time.monotonic()
        try:rows.append({'reference':phrase,'transcript':listen(model),'seconds':round(time.monotonic()-started,2)})
        except Exception as exc:rows.append({'reference':phrase,'error':f'{type(exc).__name__}: {str(exc)[:160]}'})
    return score_corpus(rows)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--model',type=Path,default=os.environ.get('LINXAI_VOICE_MODEL') or os.environ.get('LINXAI_WHISPER_MODEL'))
    source=parser.add_mutually_exclusive_group()
    source.add_argument('--reference',default=os.environ.get('LINXAI_VOICE_REFERENCE'))
    source.add_argument('--corpus',type=Path)
    parser.add_argument('--report',type=Path,default=Path('voice-acceptance.json'))
    args=parser.parse_args(argv)
    if os.environ.get('LINXAI_TEST_HARDWARE')!='1' or not args.model or not (args.reference or args.corpus):
        print('PENDING: hardware opt-in, existing local model and a spoken reference or corpus required')
        return 3
    if args.corpus:
        result={'kind':'actual microphone/local-model vocabulary run','corpus':str(args.corpus),
                **run_corpus(args.model,load_corpus(args.corpus))}
        args.report.write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps({k:result[k] for k in ('phrases','reference_words','errors','wer','passed','failed_captures')}))
        return 0 if result['passed'] else 1
    from voice.client import listen
    from voice.pipeline import wer
    transcript=listen(args.model)
    result={'kind':'actual microphone/local-model run','transcript':transcript,'reference':args.reference,**wer(args.reference,transcript)}
    args.report.write_text(json.dumps(result,indent=2)+'\n')
    return 0 if result['wer']<=TARGET else 1


if __name__=='__main__':raise SystemExit(main())
