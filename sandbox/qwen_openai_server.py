"""Session 3 sandbox: a minimal OpenAI-compatible /v1/chat/completions endpoint over a LOCAL GGUF model (llama-cpp-python),
rendering with the model's own chat template and parsing Qwen/Hermes-style <tool_call>{...}</tool_call> blocks into OpenAI
tool_calls (the same job vLLM's hermes parser does). Runs INSIDE the agent's network namespace on its own loopback.
It does not see AIF or the tools: it only turns messages into model output. Non-streaming only. Temperature 0 (reproducible)."""
import json, re, sys, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from llama_cpp import Llama

MODEL, PORT = sys.argv[1], int(sys.argv[2])
llm = Llama(model_path=MODEL, n_ctx=8192, n_threads=2, verbose=False, seed=7)
CALL = re.compile(r'<tool_call>\s*(\{.*?\})\s*</tool_call>', re.S)

def norm_messages(msgs):
    out = []
    for m in msgs:
        m = dict(m)
        if isinstance(m.get('content'), list):  # content parts -> text
            m['content'] = ''.join(p.get('text', '') for p in m['content'] if isinstance(p, dict))
        if m.get('tool_calls'):
            m['tool_calls'] = [{'type': 'function', 'id': c.get('id'), 'function': {'name': c['function']['name'], 'arguments': json.loads(c['function'].get('arguments') or '{}')}} for c in m['tool_calls']]
        if m.get('content') is None: m['content'] = ''
        out.append(m)
    return out

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj):
        b = json.dumps(obj).encode(); self.send_response(code); self.send_header('content-type', 'application/json'); self.send_header('content-length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self._send(200, {'object': 'list', 'data': [{'id': 'qwen3-0.6b-local', 'object': 'model'}]})
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get('content-length', 0))) or b'{}')
        if req.get('stream'): return self._send(400, {'error': {'message': 'streaming not supported'}})
        msgs = norm_messages(req.get('messages', []))
        if msgs and msgs[-1].get('role') == 'user' and '/no_think' not in msgs[-1]['content']: msgs[-1]['content'] += ' /no_think'
        r = llm.create_chat_completion(messages=msgs, tools=req.get('tools') or None, max_tokens=min(int(req.get('max_tokens') or 384), 512), temperature=0)
        text = r['choices'][0]['message'].get('content') or ''
        text = re.sub(r'<think>.*?</think>', '', text, flags=re.S)
        calls = []
        for m in CALL.finditer(text):
            try: c = json.loads(m.group(1))
            except Exception: continue
            calls.append({'id': 'call_' + uuid.uuid4().hex[:12], 'type': 'function', 'function': {'name': c.get('name'), 'arguments': json.dumps(c.get('arguments') or {})}})
        content = CALL.sub('', text).strip()
        msg = {'role': 'assistant', 'content': content or None}
        if calls: msg['tool_calls'] = calls
        self._send(200, {'id': 'chatcmpl-' + uuid.uuid4().hex, 'object': 'chat.completion', 'model': 'qwen3-0.6b-local',
                         'choices': [{'index': 0, 'message': msg, 'finish_reason': 'tool_calls' if calls else 'stop'}], 'usage': r.get('usage', {})})

ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
