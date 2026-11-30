import yaml, os, sys, json, glob

d = "D:/shitpost/specs/matrix-client-server/v1.19"
files = sorted(f for f in glob.glob(os.path.join(d, "*.yaml")))

results = {}
total_ops = 0

for fp in files:
    stem = os.path.splitext(os.path.basename(fp))[0]
    with open(fp, "r", encoding="utf-8") as fh:
        try:
            doc = yaml.safe_load(fh)
        except Exception as e:
            print("YAML ERROR", fp, e, file=sys.stderr)
            continue
    if not doc or "paths" not in doc:
        continue
    ops_here = []
    for path, methods in doc["paths"].items():
        if not isinstance(methods, dict):
            continue
        for method, opdef in methods.items():
            if method.lower() not in ("get","post","put","delete","patch","head","options"):
                continue
            if not isinstance(opdef, dict) or "operationId" not in opdef:
                continue
            opid = opdef.get("operationId")
            summary = opdef.get("summary") or ""
            description = opdef.get("description") or ""
            params = opdef.get("parameters") or []
            path_params = []
            query_params = []
            for p in params:
                if not isinstance(p, dict):
                    continue
                if "$ref" in p:
                    path_params.append(f"$ref:{p['$ref']}")
                    continue
                loc = p.get("in")
                name = p.get("name")
                required = p.get("required", False)
                if loc == "path":
                    path_params.append(f"{name}{'*' if required else ''}")
                elif loc == "query":
                    query_params.append(f"{name}{'*' if required else ''}")
            # request body
            body_info = None
            rb = opdef.get("requestBody")
            if rb:
                content = rb.get("content", {})
                required_body = rb.get("required", False)
                for ctype, cdef in content.items():
                    schema = cdef.get("schema", {})
                    ref = schema.get("$ref")
                    req_fields = schema.get("required", [])
                    props = list((schema.get("properties") or {}).keys())
                    body_info = {
                        "ctype": ctype,
                        "ref": ref,
                        "required": required_body,
                        "required_fields": req_fields,
                        "props": props,
                    }
            # security
            security = opdef.get("security", "UNSET")
            # responses
            responses = list((opdef.get("responses") or {}).keys())
            ops_here.append({
                "opid": opid,
                "method": method.upper(),
                "path": path,
                "path_params": path_params,
                "query_params": query_params,
                "body": body_info,
                "security": security,
                "summary": summary or description,
                "responses": responses,
            })
            total_ops += 1
    if ops_here:
        results[stem] = ops_here

print(json.dumps(results, indent=1))
print("TOTAL_OPS=", total_ops, file=sys.stderr)
