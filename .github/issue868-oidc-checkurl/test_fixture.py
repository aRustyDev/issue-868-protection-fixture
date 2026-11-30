"""Synthetic in-runner OIDC and job URL compatibility check; no token is logged."""
import dataclasses
import json
import os
import re
from urllib import request
from urllib.parse import quote, urlsplit

import graph_evidence
import graph_github
import oidc_validator


REPO = 'aRustyDev/issue-868-protection-fixture'
REF = 'refs/heads/codex/issue-868-attempt-guard'
WORKFLOW = '.github/workflows/oidc-checkurl-fixture.yml'
WORKFLOW_DIGEST = '8bb9253c2f256cfb9cf875d9e27083a2ce5693137704ef5a9de9a3d5d5fc45e9'
AUDIENCE = 'https://example.invalid/issue-868/check-run-url'


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('Unexpected redirect')


def fetch_json(url, bearer):
    req = request.Request(url, headers={'Authorization': 'Bearer ' + bearer,
                                       'Accept': 'application/json',
                                       'User-Agent': 'issue-868-oidc-fixture'})
    with request.build_opener(NoRedirect()).open(req, timeout=20) as response:
        if response.status != 200:
            raise ValueError('Unexpected status')
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError('Oversized response')
    return json.loads(data)


def main():
    env = os.environ
    assert env['GITHUB_REPOSITORY'] == REPO
    assert env['GITHUB_REF'] == REF
    assert env['GITHUB_EVENT_NAME'] == 'push'
    assert env['GITHUB_API_URL'] == 'https://api.github.com'
    assert env['GITHUB_RUN_ATTEMPT'] == '1'
    assert re.fullmatch(r'[1-9][0-9]*', env['CONTEXT_CHECK_RUN_ID'])
    request_url = env['ACTIONS_ID_TOKEN_REQUEST_URL']
    parsed = urlsplit(request_url)
    assert parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password
    assert not parsed.fragment
    separator = '&' if parsed.query else '?'
    token = fetch_json(request_url + separator + 'audience=' + quote(AUDIENCE, safe=''),
                       env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'])['value']
    validator = oidc_validator.GitHubOIDCValidator(AUDIENCE)
    claims = validator(token, oidc_validator.ISSUER, AUDIENCE)
    assert claims['check_run_id'] == env['CONTEXT_CHECK_RUN_ID']

    api_base = 'https://api.github.com/repos/' + REPO
    run = fetch_json(api_base + '/actions/runs/' + env['GITHUB_RUN_ID'], env['GH_TOKEN'])
    assert run['path'] == WORKFLOW and run['event'] == 'push'
    assert run['head_sha'] == env['GITHUB_SHA']
    workflow_id = run['workflow_id']
    config = graph_evidence.GraphConfig(
        repository_id=int(env['GITHUB_REPOSITORY_ID']), run_workflow_id=workflow_id,
        workflow_ref=REPO + '/' + WORKFLOW + '@' + REF, workflow_path=WORKFLOW,
        default_ref=REF, event='push', audience=AUDIENCE,
        preflight_job_name='oidc-preflight-url', reviewed_sha256=(WORKFLOW_DIGEST,),
        expected_job_names=('oidc-preflight-url', 'inert-dependent-url'))
    reader = graph_github.GitHubGraphReader('https://api.github.com', *REPO.split('/'),
                                           config.repository_id, env['GH_TOKEN'], max_jobs=2)
    snapshot = {'repository_id': config.repository_id, 'workflow_id': workflow_id,
                'run_id': int(env['GITHUB_RUN_ID']), 'attempt': 1,
                'workflow_path': WORKFLOW, 'ref': REF, 'event': 'push', 'sha': env['GITHUB_SHA']}
    graph = graph_evidence.GraphEvidence(config, validator, reader.list_jobs, reader.read_workflow)
    job_id = graph.verify_preflight_job(token, snapshot)
    assert type(job_id) is int and job_id > 0
    listing = reader.list_jobs(snapshot['run_id'], 1)
    preflight = next(job for job in listing.jobs if job['id'] == job_id)
    assert preflight['check_run_url'] == api_base + '/check-runs/' + claims['check_run_id']

    changed_jobs = tuple({**job, 'check_run_url': job['check_run_url'] + '?substituted=1'}
                         if job['id'] == job_id else job for job in listing.jobs)
    changed = dataclasses.replace(listing, jobs=changed_jobs)
    bad_graph = graph_evidence.GraphEvidence(config, validator, lambda *_: changed, reader.read_workflow)
    assert bad_graph.verify_preflight_job(token, snapshot) is None
    print(json.dumps({'fixture': 'signed OIDC check-run URL', 'run_id': snapshot['run_id'],
                      'attempt': snapshot['attempt'], 'workflow_id': workflow_id,
                      'preflight_job_id': job_id, 'context_check_run_id': env['CONTEXT_CHECK_RUN_ID'],
                      'signed_check_run_id_matches_context': True, 'altered_check_run_url_rejected': True,
                      'job_count_observed': listing.total_count}, sort_keys=True))


if __name__ == '__main__':
    main()
