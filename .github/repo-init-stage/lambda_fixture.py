#!/usr/bin/env python3
"""Fixture-only AWS adapters. This is not a release authorizer or signer."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def fail(message):
    raise RuntimeError(message)


def aws(*args):
    result = subprocess.run(['aws', '--region', os.environ['AWS_REGION'], 'lambda', *args,
                             '--output', 'json'], check=True, stdout=subprocess.PIPE)
    return json.loads(result.stdout or b'{}')


def check_caller():
    result = subprocess.run(['aws', '--region', os.environ['AWS_REGION'], 'sts', 'get-caller-identity', '--output', 'json'],
                            check=True, stdout=subprocess.PIPE)
    caller = json.loads(result.stdout)
    role = os.environ['ISSUE865_ROLE_NAME']
    function = os.environ['ISSUE865_FUNCTION_NAME']
    if role not in (function + '-stage', function + '-operator'):
        fail('unexpected fixture role name')
    expected = f'arn:aws:sts::646535719915:assumed-role/{role}/'
    if not role or caller.get('Account') != '646535719915' or not caller.get('Arn', '').startswith(expected):
        fail('unexpected fixture role or account')


def identity(path):
    value = json.loads(Path(path).read_text())
    name = os.environ['ISSUE865_FUNCTION_NAME']
    region = os.environ['AWS_REGION']
    account = os.environ['ISSUE865_ACCOUNT_ID']
    if not re.fullmatch(r'issue865-stage-[a-z0-9-]{1,32}', name):
        fail('unsafe function name')
    if region != 'us-east-1' or account != '646535719915':
        fail('unexpected account or region')
    target = f'arn:aws:lambda:{region}:{account}:function:{name}:stage'
    if value.get('target') != target:
        fail('target mismatch')
    for key, length in [('source_sha', 40), ('bundle_sha256', 64)]:
        if not isinstance(value.get(key), str) or not re.fullmatch('[0-9a-f]{%d}' % length, value[key]):
            fail('invalid ' + key)
    return {key: value[key] for key in ('source_sha', 'bundle_sha256', 'target')}


def state_path():
    return Path(os.environ['RUNNER_TEMP']) / 'issue865-lambda-stage-state.json'


def digest64(hex_digest):
    return base64.b64encode(bytes.fromhex(hex_digest)).decode('ascii')


def verify_version(identity_value, version):
    if not re.fullmatch(r'[1-9][0-9]*', version):
        fail('invalid published version')
    cfg = aws('get-function-configuration', '--function-name', os.environ['ISSUE865_FUNCTION_NAME'], '--qualifier', version)
    expected_arn = identity_value['target'].removesuffix(':stage') + ':' + version
    if cfg.get('FunctionArn') != expected_arn or cfg.get('Version') != version or cfg.get('CodeSha256') != digest64(identity_value['bundle_sha256']):
        fail('published function identity or code digest mismatch')


def matching_published_version(expected):
    # The CLI auto-paginates, but cap the total and reject a continuation so
    # a partial listing cannot make a matching version appear unique.
    result = aws('list-versions-by-function', '--function-name', os.environ['ISSUE865_FUNCTION_NAME'],
                 '--max-items', '201')
    if not isinstance(result, dict) or result.get('NextToken') or result.get('NextMarker'):
        fail('incomplete published version listing')
    versions = result.get('Versions')
    if not isinstance(versions, list) or not versions or len(versions) > 200:
        fail('invalid published version listing')
    seen, matches = set(), []
    function_arn = expected['target'].removesuffix(':stage')
    for item in versions:
        if not isinstance(item, dict):
            fail('invalid published version listing')
        version, code = item.get('Version'), item.get('CodeSha256')
        if (not isinstance(version, str) or
                (version != '$LATEST' and not re.fullmatch(r'[1-9][0-9]*', version)) or
                version in seen or item.get('FunctionArn') != function_arn + ':' + version or
                not isinstance(code, str) or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', code)):
            fail('invalid published version listing')
        seen.add(version)
        if version != '$LATEST' and code == digest64(expected['bundle_sha256']):
            matches.append(version)
    if len(matches) > 1:
        fail('ambiguous matching published versions')
    return matches[0] if matches else None


def alias_version(expected):
    alias = aws('get-alias', '--function-name', os.environ['ISSUE865_FUNCTION_NAME'], '--name', 'stage')
    if alias.get('AliasArn') != expected['target']:
        fail('alias ARN mismatch')
    if alias.get('RoutingConfig', {}).get('AdditionalVersionWeights'):
        fail('weighted alias routing is forbidden')
    return alias


def deploy(authorization, bundle):
    expected = identity(authorization)
    check_caller()
    state_path().unlink(missing_ok=True)
    path = Path(bundle).resolve(strict=True)
    # The caller and this adapter both verify the actual ZIP bytes immediately before use.
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected['bundle_sha256']:
        fail('deploy bundle digest mismatch')
    before = alias_version(expected)
    if not before.get('RevisionId'):
        fail('alias revision missing')
    version = matching_published_version(expected)
    if version is None:
        uploaded = aws('update-function-code', '--function-name', os.environ['ISSUE865_FUNCTION_NAME'],
                       '--zip-file', 'fileb://' + str(path), '--publish')
        version = uploaded.get('Version', '')
        if uploaded.get('CodeSha256') != digest64(expected['bundle_sha256']):
            fail('upload code digest mismatch')
        aws('wait', 'function-updated-v2', '--function-name', os.environ['ISSUE865_FUNCTION_NAME'])
    verify_version(expected, version)
    aws('update-alias', '--function-name', os.environ['ISSUE865_FUNCTION_NAME'], '--name', 'stage',
        '--function-version', version, '--revision-id', before['RevisionId'])
    after = alias_version(expected)
    if after.get('FunctionVersion') != version or not after.get('RevisionId'):
        fail('alias did not select published version')
    state = {'identity': expected, 'version': version, 'alias_revision': after['RevisionId']}
    state_path().write_text(json.dumps(state, sort_keys=True))


def inspect(authorization, invoke):
    expected = identity(authorization)
    check_caller()
    state = json.loads(state_path().read_text())
    if state.get('identity') != expected:
        fail('authorization changed since deployment')
    version = state['version']
    alias = alias_version(expected)
    if alias.get('FunctionVersion') != version or alias.get('RevisionId') != state.get('alias_revision'):
        fail('stage alias changed')
    verify_version(expected, version)
    if invoke:
        with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as tmp:
            payload = Path(tmp) / 'response.json'
            metadata = aws('invoke', '--function-name', os.environ['ISSUE865_FUNCTION_NAME'], '--qualifier', 'stage',
                           '--cli-binary-format', 'raw-in-base64-out', '--payload', '{}', str(payload))
            if metadata.get('StatusCode') != 200 or metadata.get('ExecutedVersion') != version or metadata.get('FunctionError'):
                fail('invocation executed an unexpected version or failed')
            response = json.loads(payload.read_text())
            if response != {'source_sha': expected['source_sha']}:
                fail('serving source mismatch')
    alias = alias_version(expected)
    if alias.get('FunctionVersion') != version or alias.get('RevisionId') != state.get('alias_revision'):
        fail('stage alias changed during request')


def main():
    command = Path(sys.argv[0]).name
    if command == 'deploy' and len(sys.argv) == 3:
        deploy(sys.argv[1], sys.argv[2])
    elif command == 'integrate' and len(sys.argv) == 2:
        for index in range(61):
            inspect(sys.argv[1], True)
            if index < 60:
                time.sleep(5)
    elif command == 'verify-serving' and len(sys.argv) == 2:
        inspect(sys.argv[1], True)
    else:
        fail('invalid fixture adapter invocation')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'fixture adapter failed: {error}', file=sys.stderr)
        sys.exit(1)
