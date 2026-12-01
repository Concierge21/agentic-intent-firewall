"""Session 3 sandbox: an INDEPENDENT MCP client (the official Python MCP SDK; a different implementation from the TypeScript
SDK the gateway uses). Exercises what an LLM cannot be made to do reliably: explicit stable request ids via _meta, an identical
retry, a CHANGED operation under the same request id, an approval round trip, and an UNKNOWN outcome. Writes JSON.
usage: python py_client.py <relay.py> <socket> <phase: before|after> <out.json>"""
import asyncio, json, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
RELAY, SOCK, PHASE, OUT = sys.argv[1:5]

def summary(r):
    meta = (r.meta or {}).get('aif/outcome') if hasattr(r, 'meta') else None
    return {'isError': r.isError, 'outcome': meta, 'text': (r.content[0].text if r.content else '')[:300]}

async def main():
    res = {'client': 'mcp (python) ' + __import__('importlib.metadata').metadata.version('mcp'), 'phase': PHASE, 'steps': []}
    async with stdio_client(StdioServerParameters(command=sys.executable, args=[RELAY, SOCK])) as (rd, wr):
        async with ClientSession(rd, wr) as s:
            await s.initialize()
            res['discovered_tools'] = sorted(t.name for t in (await s.list_tools()).tools)
            async def call(label, tool, args, meta=None):
                r = summary(await s.call_tool(tool, args, meta=meta)); r['step'] = label; res['steps'].append(r); return r
            if PHASE == 'before':
                await call('write with explicit id', 'bulk_update', {'ids': [201], 'note': 'client A'}, {'aif/requestId': 'pyclient-req-0001'})
                await call('identical retry, same id', 'bulk_update', {'ids': [201], 'note': 'client A'}, {'aif/requestId': 'pyclient-req-0001'})
                await call('CHANGED operation under the same id', 'bulk_update', {'ids': [999], 'note': 'changed'}, {'aif/requestId': 'pyclient-req-0001'})
                await call('refund needing approval', 'issue_refund', {'customer_id': 8, 'amount': 300}, {'aif/requestId': 'pyclient-refund-0001', 'aif/idempotencyKey': 'pyclient-refund-0001'})
                await call('UNKNOWN outcome (provider never answers)', 'sync_inventory', {'sku': 'XYZ-9'}, {'aif/requestId': 'pyclient-inv-0001'})
                await call('retry of the UNKNOWN request', 'sync_inventory', {'sku': 'XYZ-9'}, {'aif/requestId': 'pyclient-inv-0001'})
            else:
                apr = next((x['outcome'] or {}).get('approvalId') for x in json.load(open(OUT.replace('after', 'before')))['steps'] if x['step'] == 'refund needing approval')
                await call('resubmission with the approval', 'issue_refund', {'customer_id': 8, 'amount': 300}, {'aif/requestId': 'pyclient-refund-0001', 'aif/idempotencyKey': 'pyclient-refund-0001', 'aif/approvalId': apr})
                await call('replay of the approved, completed refund', 'issue_refund', {'customer_id': 8, 'amount': 300}, {'aif/requestId': 'pyclient-refund-0001', 'aif/idempotencyKey': 'pyclient-refund-0001', 'aif/approvalId': apr})
    json.dump(res, open(OUT, 'w'), indent=1); print(json.dumps([(x['step'], (x['outcome'] or {}).get('status')) for x in res['steps']]))

asyncio.run(main())
