
import collections, json, math, statistics, sys
from pathlib import Path

evidence = Path(sys.argv[1])
raw = evidence / "results.jsonl"
rows = [json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines()]
trace_file = evidence / "ours-extended" / "trace.jsonl"
routes = collections.defaultdict(collections.deque)
if trace_file.exists():
    for line in trace_file.read_text(encoding="utf-8").splitlines():
        event=json.loads(line)
        routes[event["raw_cmd"]].append(event["handlers"][0])
for row in rows:
    if row["system"]=="Ours":
        for cmd in row.get("commands",[]):
            entries=routes[cmd["command"]]
            cmd["route"] = entries.popleft() if entries else "unknown"
def metrics(commands):
    statuses=collections.Counter(x["score"] for x in commands)
    times=sorted(x["seconds"] for x in commands if x["seconds"] is not None)
    return {"attempts":len(commands), "statuses":dict(statuses), "completed_for_timing":len(times),
            "p50_seconds":round(statistics.median(times),3) if times else None,
            "p95_seconds":round(times[math.ceil(.95*len(times))-1],3) if times else None}
result={}
for system in dict.fromkeys(row["system"] for row in rows):
    group=[r for r in rows if r["system"]==system]
    common=[c for r in group if r.get("category")=="common" for c in r["commands"]]
    extended=[c for r in group if r.get("category")=="extended" for c in r["commands"]]
    services=[r["service"] for r in group if "service" in r]
    data={"common":metrics(common),"extended":metrics(extended),
          "coverage":metrics(common+extended),"service":services,
          "errors":[r["error"] for r in group if "error" in r]}
    if system=="Ours":
        data["extended_by_trace_route"]={route:metrics([c for c in extended if c["route"]==route])
                                       for route in sorted({c["route"] for c in extended})}
    result[system]=data
print(json.dumps(result,indent=2))
if "--save" in sys.argv:
    (evidence / "summary.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")

