# TraceVeil Share (traceveil-share-v1)

```jsonl
{"format":"traceveil-share-v1","version":1,"profile":"demo_504","question":"请帮我判断这次 504 对应哪条应用异常，还需哪些信息？","synthetic_demo":true}
{"source":1,"record":1,"kind":"request_gateway","fields":{"request":"REQ_01","status":504,"authorization":"[REMOVED]"}}
{"source":1,"record":2,"kind":"request_gateway","fields":{"request":"REQ_02","status":200}}
{"source":2,"record":1,"kind":"request_app","fields":{"request":"REQ_01","event":"TimeoutError","line":42,"file":"client.py"}}
{"source":2,"record":2,"kind":"request_app","fields":{"request":"REQ_02","event":"RetryOK","line":88}}
```
