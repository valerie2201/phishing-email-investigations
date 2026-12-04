"""Static phishing email analyzer. Reads .eml files only; never opens links or attachments."""
import sys, email, email.policy, re, json, os, hashlib, html
from email.utils import parseaddr

URL_RE = re.compile(r'https?://[^\s"\'<>\)\]]+', re.I)

def defang(u):
    return u.replace('http', 'hxxp').replace('.', '[.]')

def dom(addr):
    found = re.findall(r'[\w.+-]+@([\w.-]+)', addr or '')
    if found:
        return found[-1].lower().rstrip('>')
    a = parseaddr(addr or '')[1]
    return a.split('@')[-1].lower() if '@' in a else ''

def auth(m):
    ar = ' '.join(str(v) for v in (m.get_all('Authentication-Results') or []))
    out = {}
    for k in ('spf', 'dkim', 'dmarc'):
        r = re.search(k + r'=(\w+)', ar, re.I)
        out[k] = r.group(1).lower() if r else 'none'
    return out

def body_text(m):
    texts, htmls, atts = [], [], []
    for part in m.walk():
        ct = part.get_content_type()
        fn = part.get_filename()
        if fn:
            data = part.get_payload(decode=True) or b''
            atts.append({'name': fn, 'type': ct, 'sha256': hashlib.sha256(data).hexdigest()})
            continue
        if ct == 'text/plain':
            try: texts.append(part.get_content())
            except Exception: pass
        elif ct == 'text/html':
            try: htmls.append(part.get_content())
            except Exception: pass
    return '\n'.join(texts), '\n'.join(htmls), atts

def analyze(path):
    raw = open(path, 'rb').read()
    m = email.message_from_bytes(raw, policy=email.policy.default)
    txt, htm, atts = body_text(m)
    plain = txt or re.sub(r'<[^>]+>', ' ', html.unescape(htm))
    plain = re.sub(r'\s+', ' ', plain).strip()
    urls = sorted(set(URL_RE.findall(htm + ' ' + txt)))
    # anchor text vs href mismatch
    mism = []
    for href, label in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', htm, re.I | re.S):
        lab = re.sub(r'<[^>]+>', '', label).strip()
        if lab and URL_RE.match(lab) and dom('x@' + re.sub(r'^https?://', '', lab).split('/')[0]) != dom('x@' + re.sub(r'^https?://', '', href).split('/')[0]):
            mism.append((lab, href))
    received = [re.sub(r'\s+', ' ', str(r))[:220] for r in (m.get_all('Received') or [])]
    ips = sorted(set(re.findall(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]', ' '.join(received))))
    return {
        'file': os.path.basename(path),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'date': str(m['date']),
        'subject': str(m['subject']),
        'from': str(m['from']),
        'from_domain': dom(str(m['from'])),
        'reply_to': str(m['reply-to'] or '').replace('.', '[.]'),
        'return_path': str(m['return-path'] or '').replace('.', '[.]'),
        'return_path_domain': dom(str(m['return-path'] or '')),
        'message_id': str(m['message-id'] or ''),
        'to': str(m['to'] or ''),
        'auth': auth(m),
        'received_hops': len(received),
        'received_first': received[-1] if received else '',
        'sender_ips': ips,
        'urls': [defang(u) for u in urls][:15],
        'url_domains': sorted(set(re.sub(r'^https?://', '', u, flags=re.I).split('/')[0].lower() for u in urls)),
        'href_mismatch': [(defang(a), defang(b)) for a, b in mism][:5],
        'attachments': atts,
        'body_excerpt': plain[:900],
    }

if __name__ == '__main__':
    print(json.dumps([analyze(p) for p in sys.argv[1:]], indent=1, ensure_ascii=False))
