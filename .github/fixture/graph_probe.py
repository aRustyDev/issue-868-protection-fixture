import base64
import dataclasses
import hashlib
import json
import os
import re
import sys
import types
from urllib.parse import quote, urlencode
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

OWNER = 'aRustyDev'
REPO = 'issue-868-protection-fixture'
REPOSITORY_ID = 1476240218
WORKFLOW_ID = 434346476
WORKFLOW_PATH = '.github/workflows/oidc-sibling-probe.yml'
TEST_REF = 'refs/heads/codex/issue-868-oidc-probe'
WORKFLOW_REF = f'{OWNER}/{REPO}/{WORKFLOW_PATH}@{TEST_REF}'
AUDIENCE = 'https://example.invalid/issue-868-oidc-probe'
MODULE_DIGESTS = {'graph_evidence': 'a73af7f83e02969c73e1734929898aed16ef6333bb3e442c66a4ab5384cbdfe0', 'graph_github': 'dda5d1ef4eaa1ad03c6089a498e627a7d5b745d87ae6411d3632ba7f6f442837', 'oidc_validator': '8e0402c1ee6b4fdb7b09fa09eed42c77851fd09aa2f683ea17f2c63557722b80'}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('redirect')


def read_module(name):
    path = '.github/fixture/' + name + '.py'
    url = f'https://api.github.com/repos/{OWNER}/{REPO}/contents/{quote(path, safe="/")}'
    url += '?' + urlencode({'ref': os.environ['GITHUB_SHA']})
    req = Request(url, headers={'Authorization': 'Bearer ' + os.environ['GH_FIXTURE_TOKEN'],
                                'Accept': 'application/vnd.github+json',
                                'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'oidc-graph-fixture'})
    with build_opener(NoRedirect()).open(req, timeout=10) as response:
        result = json.load(response)
    if result.get('encoding') != 'base64':
        raise ValueError('module encoding')
    source = base64.b64decode(result['content'])
    if hashlib.sha256(source).hexdigest() != MODULE_DIGESTS[name]:
        raise ValueError('module digest')
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(source, name, 'exec'), module.__dict__)
    return module


def main():
    graph = read_module('graph_evidence')
    github = read_module('graph_github')
    oidc = read_module('oidc_validator')
    reader = github.GitHubGraphReader('https://api.github.com', OWNER, REPO, REPOSITORY_ID,
                                       os.environ['GH_FIXTURE_TOKEN'])
    run_id = int(os.environ['GITHUB_RUN_ID'])
    run = reader._get(f'/actions/runs/{run_id}/attempts/1')
    if run.get('id') != run_id or run.get('run_attempt') != 1:
        raise ValueError('run')
    validator = oidc.GitHubOIDCValidator(AUDIENCE)
    config = graph.GraphConfig(REPOSITORY_ID, WORKFLOW_ID, WORKFLOW_REF, WORKFLOW_PATH,
                               TEST_REF, 'push', AUDIENCE, 'alpha',
                               (os.environ['GRAPH_APPROVED_SHA256'],), ('alpha', 'beta'))
    snapshot = {'repository_id': REPOSITORY_ID, 'workflow_id': run['workflow_id'],
                'workflow_path': WORKFLOW_PATH, 'run_id': run_id, 'attempt': 1,
                'sha': run['head_sha'], 'ref': TEST_REF, 'event': run['event']}
    request_url = os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']
    request_url += ('&' if '?' in request_url else '?') + urlencode({'audience': AUDIENCE})
    request = Request(request_url, headers={'Authorization': 'Bearer ' + os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
    with urlopen(request, timeout=10) as response:
        token = json.load(response)['value']
    for label, check in (
            ('oidc', lambda: validator(token, oidc.ISSUER, AUDIENCE)),
            ('jobs', lambda: reader.list_jobs(run_id, 1)),
            ('workflow', lambda: reader.read_workflow(WORKFLOW_PATH, os.environ['GITHUB_SHA']))):
        try:
            check()
            print(json.dumps({'component': label, 'ok': True}, sort_keys=True))
        except Exception as exc:
            print(json.dumps({'component': label, 'ok': False, 'error_type': type(exc).__name__}, sort_keys=True))
            if label == 'oidc':
                try:
                    header_part, claim_part, _ = token.split('.')
                    header = json.loads(oidc._decode(header_part, 4096))
                    claims = json.loads(oidc._decode(claim_part, 24576))
                    kid = header.get('kid')
                    keys = json.loads(oidc._fetch_jwks())['keys']
                    found = [key for key in keys if key.get('kid') == kid]
                    times = all(type(claims.get(key)) is int for key in ('iat', 'nbf', 'exp'))
                    key = found[0] if len(found) == 1 else {}
                    exp = int.from_bytes(oidc._decode(key['e'], 16), 'big') if key.get('e') else None
                    print(json.dumps({'header_fields': sorted(header),
                                      'alg_is_rs256': header.get('alg') == 'RS256',
                                      'typ_is_jwt_or_absent': header.get('typ', 'JWT') == 'JWT',
                                      'kid_format_allowed': isinstance(kid, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,256}', kid) is not None,
                                      'time_types_int': times,
                                      'lifetime_le_600': times and claims['exp'] - claims['iat'] <= 600,
                                      'aud_exact': claims.get('aud') == AUDIENCE,
                                      'iss_exact': claims.get('iss') == oidc.ISSUER,
                                      'unique_kid': len(found) == 1,
                                      'key_is_rsa_rs256_sig_e65537': key.get('kty') == 'RSA' and key.get('alg') == 'RS256' and key.get('use') == 'sig' and exp == 65537}, sort_keys=True))
                except Exception:
                    print('oidc_diagnostic_failed')
    job_name = os.environ['GITHUB_JOB']
    own = graph.GraphEvidence(dataclasses.replace(config, preflight_job_name=job_name),
                              validator, reader.list_jobs, reader.read_workflow)
    as_alpha = graph.GraphEvidence(config, validator, reader.list_jobs, reader.read_workflow)
    own_allowed = own.verify(token, snapshot)
    alpha_allowed = as_alpha.verify(token, snapshot)
    expected = job_name == 'alpha'
    host_url = 'https://representatives-attempted-advances-alex.trycloudflare.com/preflight'
    post = Request(host_url, data=token.encode('ascii'), method='POST',
                   headers={'Content-Type': 'text/plain'})
    try:
        with build_opener(NoRedirect()).open(post, timeout=30) as response:
            ingress_status = response.status
    except HTTPError as exc:
        ingress_status = exc.code
    expected_status = 202 if expected else 403
    print(json.dumps({'job': job_name, 'preflight_status': ingress_status,
                      'preflight_expected_status': expected_status}, sort_keys=True))
    print(json.dumps({'job': job_name, 'own_identity_verified': own_allowed,
                      'alpha_identity_verified': alpha_allowed, 'expected_alpha': expected,
                      'match': own_allowed and alpha_allowed == expected}, sort_keys=True))
    if not own_allowed or alpha_allowed != expected or ingress_status != expected_status:
        raise ValueError('unexpected result')


try:
    main()
except Exception:
    print('graph_fixture_failed', file=sys.stderr)
    sys.exit(1)
