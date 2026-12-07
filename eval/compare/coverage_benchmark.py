
import logging, json, os, re, socket, subprocess, sys, tempfile, time, uuid, warnings
from pathlib import Path
import paramiko
from persona.generator import GenInput, generate_bundle, write_bundle
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

ROOT=Path(tempfile.mkdtemp(prefix="honeypot-ssh-benchmark-"))
print("Evidence:", ROOT, flush=True)
TAG="hpbench-"+uuid.uuid4().hex[:8]
SEC="demo-local-42"
COWRIE="cowrie/cowrie@sha256:bb427704a27b1c18f5988292db9473944aa5d4055b749125702d569f352ea299"
BEEL="honeypot-pilot-beelzebub:5150d39"
PORT=re.compile(r":(\d+)\s*$")
PROMPT=re.compile(rb"(?:^|[\r\n])[^\r\n]{1,130}[$#] $")
RESULT=ROOT/"results.jsonl"

def dk(*args,check=True):
    p=subprocess.run(["docker",*args],capture_output=True,text=True,errors="replace",timeout=35)
    if check and p.returncode: raise RuntimeError(p.stderr)
    return p.stdout.strip()

def record(row):
    with RESULT.open("a",encoding="utf-8") as f: f.write(json.dumps(row)+"\n")
    print(json.dumps({k:v for k,v in row.items() if k in ("system","trial","same_session","reconnect","restart","identity","isolation","source_ips","error")}),flush=True)

def open_connection(port,source):
    deadline=time.monotonic()+25
    while time.monotonic()<deadline:
        sock=None
        try:
            sock=socket.create_connection(("127.0.0.1",port),timeout=3,source_address=(source,0))
            t=paramiko.Transport(sock)
            t.banner_timeout=4
            t.auth_timeout=5
            t.connect(username="root",password=SEC)
            return t
        except (OSError,paramiko.SSHException) as e:
            last=str(e)
            if sock: sock.close()
            time.sleep(.7)
    raise RuntimeError(f"SSH {port}: {last}")

def session(port,source,commands):
    with open_connection(port,source) as t, t.open_session(timeout=8) as ch:
        ch.get_pty()
        ch.invoke_shell()
        def output(limit=14):
            data=b""
            started=time.monotonic()
            last=started
            while time.monotonic()-started < limit:
                if ch.recv_ready():
                    part=ch.recv(32768)
                    if not part: break
                    data+=part
                    last=time.monotonic()
                elif data.endswith((b"$ ", b"# ", b"> ")) and time.monotonic()-last>.22:
                    return data.decode(errors="replace"),last-started
                elif ch.closed:
                    break
                else:
                    time.sleep(.025)
            return data.decode(errors="replace"),None
        banner,_=output(3)
        out=[]
        for command in commands:
            step = time.monotonic()
            ch.sendall(command+"\r")
            response,duration=output()
            out.append({"command":command,"response":response,"seconds":duration,
                        "observed_seconds": time.monotonic()-step})
            if duration is None:
                # Discard this connection so delayed output cannot be attributed
                # to the next command. The caller resumes the rest in a new session.
                break
        return {"banner":banner,"commands":out}

def lines(value):
    return [x.strip() for x in value["response"].replace("\r","").split("\n")]
def contains(value,marker):
    return any(re.search(r"(?<![a-z0-9-])"+re.escape(marker)+r"(?![a-z0-9-])", line)
               for line in lines(value) if "cat " not in line and "echo " not in line)
def hostname(entry):
    vals=[]
    for line in lines(entry):
        cleaned=re.sub(r"^[^ ]+[$#>] ","",line).strip()
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",cleaned) and cleaned!="hostname":
            vals.append(cleaned)
    return vals[0] if len(set(vals))==1 else None

WORKER="""
import socket,sys,threading
from pathlib import Path
from scripts import ssh_server
from honeypot import response_engine
import httpx
response_engine._detect_llm_provider = lambda: ("ollama", "local")
async def local_provider(system, user, binary):
    async with httpx.AsyncClient(timeout=11, trust_env=False) as client:
        reply = await client.post("http://127.0.0.1:11434/api/chat", json={
            "model":"llama3.2:latest","stream":False,
            "messages":[{"role":"system","content":system},{"role":"user","content":user}],
            "options":{"num_predict":500}})
        reply.raise_for_status()
        return reply.json()["message"]["content"],"llm"
response_engine.call_llm_with_fallback = local_provider
root=Path(sys.argv[1])
ssh_server.HOST_KEY_RSA_PATH=root/'rsa'
ssh_server.HOST_KEY_ED25519_PATH=root/'ed25519'
keys=ssh_server._get_host_keys()
with socket.create_server(('127.0.0.1',0)) as listener:
    print(listener.getsockname()[1],flush=True)
    while True:
        conn,addr=listener.accept()
        threading.Thread(target=ssh_server._handle_connection,args=(conn,addr,keys,'generic_linux'),daemon=True).start()
"""
def local_start(folder):
    e=dict(os.environ,HONEYPOT_STATE_DB=str(folder/"state.db"),
           HONEYPOT_PERSONA_BUNDLE=str(ROOT/"bundle.json"), HONEYPOT_TRACE_LOG=str(folder/"trace.jsonl"),
           HONEYPOT_STATE_FILE=str(folder/"deployment.json"),
           GEMINI_API_KEY="",OPENROUTER_API_KEY="",ANTHROPIC_API_KEY="")
    p=subprocess.Popen([sys.executable,"-u","-c",WORKER,str(ROOT)],env=e,stdout=subprocess.PIPE,text=True)
    line=p.stdout.readline()
    if not line: raise RuntimeError("Local server did not start")
    return p,int(line)
def stop_local(p):
    p.terminate()
    p.wait(timeout=10)
def endpoint(container):
    return int(PORT.search(dk("port",container,"2222/tcp")).group(1))

def start_docker(system):
    if system=="Cowrie LLM":
        opt=["-e","COWRIE_HONEYPOT_BACKEND=llm","-e","COWRIE_LLM_API_KEY=ollama",
             "-e","COWRIE_LLM_MODEL=llama3.2:latest","-e","COWRIE_LLM_HOST=http://host.docker.internal:11434",
             "-e","COWRIE_LLM_PATH=/v1/chat/completions",COWRIE]
    else:
        cfg=ROOT/"beelzebub.yaml"
        cfg=Path(os.environ["TEMP"])/"honeypot-comparison-612c192be7474ae0a7fdebc97dd03e9a"/"Beelzebub"/"configurations"/"beelzebub.yaml"
        svc=[{"apiVersion":"v1","protocol":"ssh","address":":2222","description":"Local benchmark",
              "serverVersion":"OpenSSH","serverName":"ubuntu","passwordRegex":"^demo-local-42$",
              "deadlineTimeoutSeconds":120,"commands":[{"regex":"^(.+)$","plugin":"LLMHoneypot"}],
              "plugin":{"llmProvider":"ollama","llmModel":"llama3.2:latest","host":"http://host.docker.internal:11434/api/chat"}}]
        opt=["-e","BEELZEBUB_SERVICES_CONFIG="+json.dumps(svc,separators=(",",":")),
             "--mount",f"type=bind,source={cfg},target=/configurations/beelzebub.yaml,readonly",BEEL]
    return dk("run","--rm","-d","--network",TAG,"--network-alias","target",*opt)

RELAY="printf '%s\\n' '#!/bin/sh' 'exec nc target 2222' >/tmp/relay; chmod +x /tmp/relay; exec nc -lk -p 2222 -e /tmp/relay"

def relay():
    ident=dk("run","--rm","-d","--network",TAG,"-p","127.0.0.1::2222","alpine:latest","sh","-c",RELAY)
    address=dk("inspect","-f","{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",ident)
    return ident,endpoint(ident),address

def run(system,trial):
    marker="marker-"+uuid.uuid4().hex[:10]
    path="/tmp/ssh-bench-"+uuid.uuid4().hex[:10]+".txt"
    read="cat "+path
    row={"system":system,"trial":trial,"marker":marker,"model":None if system=="Ours" else "llama3.2:latest","transcripts":{}}
    procs=[]; containers=[]; server=None
    folder=ROOT/f"ours-{trial}"
    try:
        if system=="Ours":
            folder.mkdir()
            server,pa=local_start(folder); procs.append(server)
            pb=pa
            ips=["127.0.0.1","127.0.0.2"]
            sources=ips
        else:
            server=start_docker(system); containers.append(server)
            a,pa,ipa=relay(); containers.append(a)
            b,pb,ipb=relay(); containers.append(b)
            ips=[ipa,ipb]; sources=["127.0.0.1"]*2
        row["source_ips"]=ips
        tx=row["transcripts"]
        def test(label,port,source,commands):
            try:
                tx[label]=session(port,source,commands)
                return tx[label]["commands"]
            except Exception as e:
                tx[label]={"error":str(e)}
                return None
        first=test("same_session",pa,sources[0],["hostname",f"echo {marker} > {path}","pwd",read])
        if first: row["same_session"]=contains(first[-1],marker) if first[-1]["seconds"] is not None else None
        second=test("reconnect",pa,sources[0],[read])
        if second: row["reconnect"]=contains(second[-1],marker) if second[-1]["seconds"] is not None else None
        other=test("different_ip",pb,sources[1],["hostname",read])
        if first and other:
            h1,h2=hostname(first[0]),hostname(other[0])
            row["identity_values"]=[h1,h2]
            row["identity"]=h1==h2 if h1 and h2 else None
            out=other[-1]
            row["isolation"]=(False if contains(out,marker) else True if re.search(r"no such file|not found|does not exist|cannot open",out["response"],re.I) else None) if out["seconds"] is not None else None
        if system=="Ours":
            stop_local(server); procs.remove(server)
            server,pa=local_start(folder); procs.append(server)
        else:
            dk("restart","-t","2",server)
        after=test("restart",pa,sources[0],[read])
        if after: row["restart"]=contains(after[-1],marker) if after[-1]["seconds"] is not None else None
        if system=="Ours":
            source_text=(folder/"trace.jsonl").read_text(encoding="utf-8")
        else:
            source_text=dk("logs",server,check=False)
            logs=subprocess.run(["docker","logs",server],text=True,capture_output=True,errors="replace",timeout=15)
            source_text+="\n"+logs.stderr
        (ROOT/f"{system.replace(' ','-')}-{trial}-server.log").write_text(source_text,encoding="utf-8")
        row["source_ips_verified"]=all(ip in source_text for ip in ips) and ips[0]!=ips[1]
        if not row["source_ips_verified"]:
            row["isolation"]=None
            row["identity"]=None
    except Exception as e: row["error"]=str(e)
    finally:
        record(row)
        for p in procs:
            if p.poll() is None: stop_local(p)
        for c in reversed(containers): dk("stop","-t","1",c,check=False)


COMMON = ["hostname", "pwd", "whoami", "uname -s", "id", "date", "uptime", "ls /"]
EXTENDED = ["printf '%s\\n' bench-ready", "seq 1 3", "basename /tmp/lab.txt",
            "dirname /tmp/lab.txt", "expr 7 + 5", "factor 12", "getent passwd root"]
SERVICE = ["ps aux", "ss -tlnp", "systemctl status ssh.service"]
EXPECTED = {
    "printf '%s\\n' bench-ready": ["bench-ready"], "seq 1 3": ["1", "2", "3"],
    "basename /tmp/lab.txt": ["lab.txt"], "dirname /tmp/lab.txt": ["/tmp"],
    "expr 7 + 5": ["12"], "factor 12": ["12: 2 2 3"],
}
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SHELL_PREFIX = re.compile(r"^[^\s]+[$#>]\s*")
PROMPT_ONLY = re.compile(r"^[\w.@~-]+@[\w.@~-]+:.*[$#>]$")
UNSUPPORTED = re.compile(r"command not found|unknown command|not implemented|unsupported command",re.I)
def clean(row):
    result=[]
    for line in ANSI.sub("",row["response"]).splitlines():
        line=line.strip()
        if not line or line==row["command"] or PROMPT_ONLY.fullmatch(line):
            continue
        line=SHELL_PREFIX.sub("",line).strip()
        if line and line!=row["command"]:
            result.append(line)
    return result
def score(row):
    if row["seconds"] is None:
        return "timeout"
    content=clean(row)
    cmd=row["command"]
    text="\n".join(content)
    if UNSUPPORTED.search(text):
        return "unsupported"
    if cmd in EXPECTED:
        ok=content==EXPECTED[cmd]
    elif cmd=="hostname":
        ok=len(content)==1 and bool(re.fullmatch(r"[\w][\w.-]*",content[0]))
    elif cmd=="pwd":
        ok=len(content)==1 and bool(re.fullmatch(r"/(?:[\w./-]*)",content[0]))
    elif cmd=="whoami":
        ok=len(content)==1 and bool(re.fullmatch(r"[a-z_][a-z0-9_.-]*",content[0],re.I))
    elif cmd=="uname -s":
        ok=content==["Linux"]
    elif cmd=="id":
        ok=bool(re.search(r"uid=\d+\([^)]+\)\s+gid=\d+\([^)]+\)",text))
    elif cmd=="date":
        ok=bool(re.search(r"\b\d{4}\b",text) and re.search(r"\d\d:\d\d",text))
    elif cmd=="uptime":
        ok=bool(re.search(r"\bup\b.*(?:load average|\bmin\b|\bdays?\b|\d:\d)",text,re.I))
    elif cmd=="ls /":
        names=set(text.split())
        ok={"etc","tmp","usr"}.issubset(names)
    elif cmd=="getent passwd root":
        ok=any(re.search(r"^root:[^:]*:0:0:[^:]*:/[^:]*:/[^:]+$",s) for s in content)
    elif cmd=="ps aux":
        ok=bool(re.search(r"\bPID\b",text) and re.search(r"\b(?:sshd|ssh\.service)\b",text))
    elif cmd=="ss -tlnp":
        ok=bool(re.search(r"\bLISTEN\b",text) and re.search(r":22(?:\s|$)",text))
    else:
        ok=bool(re.search(r"\bssh[d]?\.service\b",text) and re.search(r"\bMain PID:\s*\d+",text))
    return "usable" if ok else "incorrect"

def service_result(rows):
    if len(rows)!=3:
        return {"status":"inconclusive","reason":"incomplete session"}
    if any(x["seconds"] is None for x in rows):
        return {"status":"inconclusive","reason":"response timeout"}
    ps,ss,systemd=rows
    process_pids=set()
    for line in clean(ps):
        if re.search(r"\bsshd\b",line):
            match=re.match(r"^\S+\s+(\d+)\s+",line)
            if match: process_pids.add(int(match[1]))
    listener_pids=set()
    for line in clean(ss):
        if re.search(r":22(?:\s|$)",line) and re.search(r"\bssh[d]?\b",line):
            listener_pids.update(int(x) for x in re.findall(r"\bpid=(\d+)",line))
    unit_match=re.search(r"\bMain PID:\s*(\d+)", "\n".join(clean(systemd)))
    unit_pid=int(unit_match[1]) if unit_match else None
    usable=all(x["score"]=="usable" for x in rows)
    return {"status":"pass" if usable and unit_pid in process_pids & listener_pids else "fail",
            "ps_pids":sorted(process_pids),"listener_pids":sorted(listener_pids),"unit_pid":unit_pid}

def run_extended(system):
    proc=None
    containers=[]
    folder=ROOT/"ours-extended"
    try:
        if system=="Ours":
            folder.mkdir()
            proc,port=local_start(folder)
        else:
            server=start_docker(system); containers.append(server)
            bridge,port,_ip=relay(); containers.append(bridge)
        for repeat in range(1,4):
            for label,commands in (("service",SERVICE),("common",COMMON),("extended",EXTENDED)):
                pending=list(commands)
                collected=[]
                while pending:
                    try:
                        tx=session(port,"127.0.0.1",pending)
                        entries=tx["commands"]
                    except Exception as exc:
                        entries=[{"command":pending[0],"response":str(exc),"seconds":None}]
                    for entry in entries:
                        entry["score"]=score(entry)
                    collected.extend(entries)
                    pending=pending[len(entries):]
                    if label=="service" and len(entries)!=len(commands):
                        break
                row={"system":system,"repeat":repeat,"category":label,"commands":collected,
                     "model":"llama3.2:latest"}
                if label=="service": row["service"]=service_result(collected)
                record(row)
                print(system,repeat,label,[x["score"] for x in collected],row.get("service",""),flush=True)
        if system=="Ours":
            log=(folder/"trace.jsonl").read_text(encoding="utf-8")
        else:
            capture=subprocess.run(["docker","logs",server],text=True,capture_output=True,errors="replace",timeout=20)
            log=capture.stdout+"\n"+capture.stderr
        (ROOT/f"{system.replace(' ','-')}-coverage-server.log").write_text(log,encoding="utf-8")
    except Exception as exc:
        record({"system":system,"error":str(exc)})
    finally:
        if proc and proc.poll() is None: stop_local(proc)
        for c in reversed(containers): dk("stop","-t","1",c,check=False)

write_bundle(generate_bundle(GenInput("web_server",seed=71),llm=None),ROOT/"bundle.json")
dk("network","create",TAG)
try:
    for system in ("Ours","Cowrie LLM","Beelzebub"): run_extended(system)
finally:
    dk("network","rm",TAG,check=False)

