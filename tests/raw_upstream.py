"""An MCP upstream over stdio in plain Python, for exact control of what is on the wire.

``raw_upstream.py ERA [QUIRK]``: ERA is ``2025-11-25`` (initialize only) or ``2026-07-28``
(sessionless only); both list exactly the same tools. QUIRK changes one thing:
``exits`` ends the process at a request it does not know, and ``input`` answers a call
with a request for input.
"""
import json
import sys

ERA, QUIRK = sys.argv[1], (sys.argv + [''])[2]
OBJECT = {'type': 'object'}
TOOLS = [
    {'name': 'plain', 'description': 'Plain.', 'inputSchema': OBJECT},
    {'name': 'hints', 'title': 'Shown title', 'description': 'Every hint, and some of its own.',
     'inputSchema': {**OBJECT, 'properties': {'a': {'type': 'string', 'x-own': 1}}, 'required': ['a'],
                     'additionalProperties': False, '$defs': {'d': {'type': 'integer'}}, 'x-top': [1, None, 'é']},
     'annotations': {'title': 'T', 'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True,
                     'openWorldHint': False, 'vendorHint': {'level': 5, 'none': None}, 'snake_key': 1}},
    {'name': 'structured', 'description': '', 'inputSchema': OBJECT,
     'outputSchema': {**OBJECT, 'properties': {'n': {'type': 'integer'}}, 'required': ['n']}},
    {'name': 'nothing', 'inputSchema': {**OBJECT, 'properties': {'a': True}}, 'annotations': {},
     '_meta': {'vendor/x': 1}},
]
UNTYPED = [                                     # accepted from servers up to 2025-11-25 only
    {'name': 'empty_schema', 'description': 'No schema at all.', 'inputSchema': {}},
    {'name': 'untyped', 'description': 'Schemas without a type.', 'inputSchema': {'properties': {'a': {}}},
     'outputSchema': {'properties': {'n': {'type': 'integer'}}}},
]


def answer(method, params):
    if method == 'initialize' and ERA != '2026-07-28':
        return {'protocolVersion': params['protocolVersion'], 'capabilities': {'tools': {}},
                'serverInfo': {'name': 'raw', 'version': '1'}}
    if method == 'server/discover' and ERA == '2026-07-28':
        return {'supportedVersions': [ERA], 'capabilities': {'tools': {}}, 'resultType': 'complete',
                'ttlMs': 0, 'cacheScope': 'private'}
    if method == 'ping' and ERA != '2026-07-28':
        return {}
    if method == 'tools/list':
        if ERA == '2026-07-28':
            return {'tools': TOOLS, 'resultType': 'complete', 'ttlMs': 0, 'cacheScope': 'private'}
        return {'tools': TOOLS + UNTYPED}
    if method == 'tools/call':
        if QUIRK == 'input':
            return {'resultType': 'input_required', 'requestState': 'state', 'inputRequests': {
                'q': {'method': 'elicitation/create', 'params': {'mode': 'form', 'message': 'Sure?',
                                                                 'requestedSchema': {**OBJECT, 'properties': {}}}}}}
        result = {'content': [{'type': 'text', 'text': json.dumps(params.get('arguments'))}],
                  'structuredContent': {'n': 1}}
        return {**result, 'resultType': 'complete'} if ERA == '2026-07-28' else result
    if QUIRK == 'exits':
        sys.exit(1)
    return None


for line in sys.stdin:
    message = json.loads(line)
    if 'id' not in message:
        continue
    result = answer(message['method'], message.get('params') or {})
    outcome = {'error': {'code': -32601, 'message': 'Method not found'}} if result is None else {'result': result}
    print(json.dumps({'jsonrpc': '2.0', 'id': message['id'], **outcome}), flush=True)
