"""Read a bounded, in-memory snapshot. No user paths, external resources or writes."""
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser

try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    if sys.platform.startswith('linux'):
        resource.setrlimit(resource.RLIMIT_AS, (640*1024**2, 640*1024**2))
except (ImportError, OSError, ValueError):
    pass

# A conservative From_ subset. Never split on an arbitrary "From " in the body.
separator = re.compile(rb'^From [^\r\n]{1,256} (?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) '
                       rb'(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} '
                       rb'\d\d:\d\d(?::\d\d)?(?: [^\r\n]{1,30})? \d{4}(?: [^\r\n]{1,40})?\r?\n', re.M)
unsafe = re.compile(r'[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]')

def clean(text, limit):
    return unsafe.sub('�', str(text)[:limit].replace('\r\n','\n'))

def blocks(data):
    if not data.startswith(b'From '):
        yield data
        return
    if not separator.match(data):
        raise ValueError('unrecognized format')
    start = None
    for line in separator.finditer(data):
        if start is not None:
            yield data[start:line.start()]
        start = line.end()
    yield data[start:]

def extract(data):
    if not 0<len(data)<=24*1024**2:
        raise ValueError('size')
    results = []
    remaining = 2_000_000
    skipped = 0
    partial = False
    for n, raw in enumerate(blocks(data)):
        if n>=2000 or remaining<5000:
            partial = True
            break
        try:
            end = re.search(rb'\r?\n\r?\n',raw[:65536])
            if not end or b'\x00' in raw[:end.start()]:
                raise ValueError('invalid header')
            msg = BytesParser(policy=policy.default).parsebytes(raw)
            if len(msg.get_all('from', []))!=1:
                raise ValueError('from')
            file_names = []
            for i, part in enumerate(msg.walk()):
                if i>=100:
                    raise ValueError('too many parts')
                if part.get_filename() or part.get_content_disposition()=='attachment':
                    file_names.append(clean(part.get_filename() or 'attachment', 150))
            # No HTML fallback and no attachment payloads in the return type.
            plain=msg.get_body(preferencelist=('plain',))
            text=plain.get_content() if plain and not plain.get_filename() else ''
            if not isinstance(text,str):
                raise ValueError('body')
            size=min(100000,remaining-4500)
            entry={'hash':hashlib.sha256(raw).hexdigest(),'from':clean(msg['from'],350),
                   'to':clean(msg.get('to',''),350),'subject':clean(msg.get('subject',''),500),
                   'date':clean(msg.get('date',''),100),'files':file_names[:20],
                   'body':clean(text,size),'truncated':len(text)>size or len(file_names)>20}
            remaining-=4500+len(entry['body'])
            results.append(entry)
        except (LookupError, ValueError, RecursionError, TypeError, AttributeError, UnicodeError):
            skipped+=1
    return {'items':results,'skipped':skipped,'partial':partial}

try:
    sys.stdout.write(json.dumps(extract(sys.stdin.buffer.read(24*1024**2+1)),ensure_ascii=False))
except Exception:
    sys.exit(65)
