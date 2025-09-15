# fuzzer.py
import requests
import urllib.parse
import time
from payloads import NOSQLI_PAYLOADS

def inject_payloads_to_params(params, payload):
    """Injects the payload into every parameter value."""
    return {k: v + payload for k, v in params.items()}

def analyze_response(response, baseline_text, threshold=0.3):
    """Detects anomalies in response content and timing."""
    # Simple analysis: content difference or significant delay
    if abs(len(response.text) - len(baseline_text)) > int(len(baseline_text) * threshold):
        return "Response size anomaly"
    if "MongoDB" in response.text or "NoSQL" in response.text or "error" in response.text.lower():
        return "Error message detected"
    return None

def fuzz_url(url, method="GET", params=None, data=None, headers=None):
    headers = headers or {}
    results = []
    # Get baseline response
    if method == "GET":
        base_resp = requests.get(url, params=params, headers=headers)
        baseline_text = base_resp.text
        target_params = params
    else:
        base_resp = requests.post(url, data=data, headers=headers)
        baseline_text = base_resp.text
        target_params = data

    if not target_params:
        print("No parameters to fuzz.")
        return []

    # Inject and send payloads
    for payload in NOSQLI_PAYLOADS:
        injected = inject_payloads_to_params(target_params, payload)
        start = time.time()
        if method == "GET":
            resp = requests.get(url, params=injected, headers=headers)
        else:
            resp = requests.post(url, data=injected, headers=headers)
        elapsed = time.time() - start
        finding = analyze_response(resp, baseline_text)
        if finding or elapsed > 5:  # 5 seconds for time-based NoSQLi
            results.append({
                "payload": payload,
                "params": injected,
                "finding": finding or (f"Slow response ({elapsed:.2f}s)"),
                "status_code": resp.status_code,
                "response_sample": resp.text[:200]
            })
    return results

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Web NoSQLi Fuzzer")
    parser.add_argument("url", help="Target URL")
    parser.add_argument("--method", choices=["GET", "POST"], default="GET")
    parser.add_argument("--params", help="URL/query or POST params in key1=val1&key2=val2 format")
    parser.add_argument("--headers", help="Custom headers in key:val,key2:val2 format")
    args = parser.parse_args()

    # Parse params
    params = dict(urllib.parse.parse_qsl(args.params)) if args.params else {}
    # Parse headers
    headers = dict(x.split(":", 1) for x in args.headers.split(",") if ":" in x) if args.headers else {}

    findings = fuzz_url(
        args.url,
        method=args.method,
        params=params if args.method == "GET" else None,
        data=params if args.method == "POST" else None,
        headers=headers
    )
    if findings:
        print("\nPossible NoSQL Injection findings:\n")
        for f in findings:
            print(f"Payload: {f['payload']}\nParams: {f['params']}\nFinding: {f['finding']}\nStatus: {f['status_code']}\nSample: {f['response_sample']}\n---")
    else:
        print("No obvious NoSQLi detected with tested payloads.")