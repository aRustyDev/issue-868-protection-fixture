import base64
import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import time
import types
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

OWNER = 'aRustyDev'
REPO = 'issue-868-protection-fixture'
REPOSITORY_ID = 1476240218
WORKFLOW_ID = 434346476
WORKFLOW_PATH = '.github/workflows/oidc-sibling-probe.yml'
DEFAULT_REF = 'refs/heads/codex/issue-868-oidc-probe'
WORKFLOW_REF = f'{OWNER}/{REPO}/{WORKFLOW_PATH}@{DEFAULT_REF}'
AUDIENCE = 'https://example.invalid/issue-868-oidc-probe'
API = f'https://api.github.com/repos/{OWNER}/{REPO}'


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('redirect')


API_OPENER = build_opener(NoRedirect())


def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def length(n):
    if n < 128:
        return bytes([n])
    value = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([128 + len(value)]) + value


def tlv(tag, value):
    return bytes([tag]) + length(len(value)) + value


def integer(value):
    value = value.lstrip(b'\x00') or b'\x00'
    return tlv(2, (b'\x00' if value[0] & 128 else b'') + value)


def public_pem(key):
    rsa = tlv(48, integer(unb64(key['n'])) + integer(unb64(key['e'])))
    algorithm = bytes.fromhex('300d06092a864886f70d0101010500')
    spki = tlv(48, algorithm + tlv(3, b'\x00' + rsa))
    return b'-----BEGIN PUBLIC KEY-----\n' + base64.encodebytes(spki) + b'-----END PUBLIC KEY-----\n'


def verify_signature(pem, signature, message):
    pubread, pubwrite = os.pipe()
    sigread, sigwrite = os.pipe()
    try:
        os.write(pubwrite, pem)
        os.write(sigwrite, signature)
        os.close(pubwrite)
        os.close(sigwrite)
        result = subprocess.run(
            ['openssl', 'dgst', '-sha256', '-verify', f'/dev/fd/{pubread}',
             '-signature', f'/dev/fd/{sigread}'], input=message,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            pass_fds=(pubread, sigread), timeout=10)
        return result.returncode == 0
    finally:
        os.close(pubread)
        os.close(sigread)


def validate_token(token, issuer, audience):
    parts = token.split('.')
    if len(parts) != 3:
        raise ValueError('structure')
    header = json.loads(unb64(parts[0]))
    payload = json.loads(unb64(parts[1]))
    if header.get('alg') != 'RS256' or not isinstance(header.get('kid'), str):
        raise ValueError('algorithm')
    with urlopen('https://token.actions.githubusercontent.com/.well-known/jwks', timeout=10) as response:
        keys = json.load(response)['keys']
    matches = [k for k in keys if k.get('kid') == header['kid'] and k.get('kty') == 'RSA' and k.get('use') == 'sig']
    if (len(matches) != 1 or not verify_signature(public_pem(matches[0]), unb64(parts[2]),
                                                   (parts[0] + '.' + parts[1]).encode('ascii'))):
        raise ValueError('signature')
    now = int(time.time())
    if (payload.get('iss') != issuer or payload.get('aud') != audience
            or type(payload.get('exp')) is not int or payload['exp'] <= now
            or type(payload.get('nbf')) is not int or payload['nbf'] > now
            or type(payload.get('iat')) is not int or payload['iat'] > now):
        raise ValueError('claims')
    return payload


def get(path, query=None):
    url = API + path
    if query:
        url += '?' + urlencode(query)
    req = Request(url, headers={'Authorization': 'Bearer ' + os.environ['GH_FIXTURE_TOKEN'],
                                'Accept': 'application/vnd.github+json',
                                'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'oidc-graph-fixture'})
    with API_OPENER.open(req, timeout=10) as response:
        return json.load(response)


def read_file(path, sha):
    response = get('/contents/' + quote(path, safe='/'), {'ref': sha})
    if response.get('encoding') != 'base64':
        raise ValueError('content encoding')
    return base64.b64decode(response['content'], validate=False)


def main():
    module_bytes = read_file('.github/fixture/graph_evidence.py', os.environ['GITHUB_SHA'])
    if hashlib.sha256(module_bytes).hexdigest() != 'bfe975b5db1a5d59e7e6513375637c6734c04289336c0e849cce87da99d41ab2':
        raise ValueError('graph module digest')
    graph = types.ModuleType('fixture_graph_evidence')
    sys.modules[graph.__name__] = graph
    exec(compile(module_bytes, graph.__name__, 'exec'), graph.__dict__)
    run_id = int(os.environ['GITHUB_RUN_ID'])
    run = get(f'/actions/runs/{run_id}/attempts/1')
    if run.get('id') != run_id or run.get('run_attempt') != 1:
        raise ValueError('run')

    def list_jobs(requested_run, attempt):
        jobs = []
        page = 1
        total = None
        while True:
            result = get(f'/actions/runs/{requested_run}/attempts/{attempt}/jobs', {'per_page': 100, 'page': page})
            if total is not None and total != result['total_count']:
                raise ValueError('job count changed')
            total = result['total_count']
            if total != 2:
                raise ValueError('unexpected fixture job count')
            batch = result['jobs']
            jobs.extend(batch)
            if len(jobs) >= total:
                break
            if not batch or page >= 100:
                raise ValueError('incomplete pagination')
            page += 1
        return graph.JobListing(requested_run, attempt, total, tuple(jobs), len(jobs) == total)

    config = graph.GraphConfig(REPOSITORY_ID, WORKFLOW_ID, WORKFLOW_REF, WORKFLOW_PATH,
                               DEFAULT_REF, 'push', AUDIENCE, 'alpha',
                               (os.environ['GRAPH_APPROVED_SHA256'],))
    verifier = graph.GraphEvidence(config, validate_token, list_jobs, read_file)
    snapshot = {'repository_id': REPOSITORY_ID, 'workflow_id': run['workflow_id'],
                'workflow_path': WORKFLOW_PATH, 'run_id': run_id, 'attempt': 1,
                'sha': run['head_sha'], 'ref': DEFAULT_REF, 'event': run['event']}
    request_url = os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']
    request_url += ('&' if '?' in request_url else '?') + urlencode({'audience': AUDIENCE})
    request = Request(request_url, headers={'Authorization': 'Bearer ' + os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
    with urlopen(request, timeout=10) as response:
        token = json.load(response)['value']
    job_name = os.environ['GITHUB_JOB']
    own_verifier = graph.GraphEvidence(dataclasses.replace(config, preflight_job_name=job_name),
                                       validate_token, list_jobs, read_file)
    own_allowed = own_verifier.verify(token, snapshot)
    allowed = verifier.verify(token, snapshot)
    expected = job_name == 'alpha'
    print(json.dumps({'job': job_name, 'own_identity_verified': own_allowed,
                      'alpha_identity_verified': allowed, 'expected_alpha': expected,
                      'match': own_allowed and allowed == expected}, sort_keys=True))
    if not own_allowed or allowed != expected:
        raise ValueError('unexpected result')


try:
    main()
except Exception:
    print('graph_fixture_failed', file=sys.stderr)
    sys.exit(1)
