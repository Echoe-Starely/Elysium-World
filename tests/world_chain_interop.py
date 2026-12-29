"""Run in an empty Linux network namespace. Every transition needs a real peer."""
import argparse
import base64
import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import uuid
from urllib.parse import urlencode
from contextlib import asynccontextmanager, AsyncExitStack
from world_protocol_interop import (
    certificates, isolated_peer, transparent_network, child, request, unused_port,
    transfer, transparent_echo, stop, PEER, ORIGIN,
)
from world_extended_interop import greeting


@asynccontextmanager
async def next_peer(previous, index):
    guard = await asyncio.create_subprocess_exec("unshare", "--net", "--", "sleep", "300")
    try:
        await asyncio.sleep(.1)
        assert guard.returncode is None
        enter = ["nsenter", "-t", str(guard.pid), "-n", "--"]
        subnet = f"10.77.{85+index}."
        for ns, cmd in [
            (previous, f"link add out type veth peer name incoming netns {guard.pid}"),
            (previous, f"addr add {subnet}1/30 dev out"),
            (previous, "link set out up"),
            (enter, "link set lo up"),
            (enter, f"addr add {subnet}2/30 dev incoming"),
            (enter, "link set incoming up"),
        ]:
            subprocess.run([*ns,"ip",*cmd.split()], check=True)
        assert not subprocess.check_output([*enter,"ip","route","show","default"])
        yield enter, subnet+"2"
    finally:
        await stop(guard)


CARRIERS = ("ws", "wss", "mws", "upgrade", "fast", "kcp", "obfs")


def options(root, kind, host, name, port):
    key = secrets.token_hex(16)
    uid = str(uuid.uuid4())
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/"server.pem").read_text())).hexdigest()
    tls = dict(enabled=True,certificate_path="server.pem",key_path="server.key")
    node = dict(name=name, server=host, port=port, udp=True)
    server = dict(listen=host,listen_port=port)
    if kind in ("socks5","http"):
        login = dict(username="local", password=key)
        node.update(type=kind,**login)
        server.update(type="socks" if kind=="socks5" else "http",users=[login])
    elif kind in ("ss","ss-uot","ss-mux",*CARRIERS):
        node.update(type="ss",cipher="aes-128-gcm",password=key)
        server.update(type="shadowsocks",method="aes-128-gcm",password=key)
        if kind in CARRIERS:
            server.update(listen="127.0.0.1",listen_port=port+100,network="tcp")
            plugin="gost-plugin" if kind in ("ws","mws") else "v2ray-plugin"
            opts=dict(mode="websocket",mux=kind=="mws",host="localhost",path="/transit",
                      headers={"X-World":"checked"},tls=kind in ("wss","mws"))
            if opts["tls"]:
                opts.update(fingerprint=pin)
            if kind in ("upgrade","fast"):
                opts.update({"v2ray-http-upgrade":True,"v2ray-http-upgrade-fast-open":kind=="fast"})
            if kind=="kcp":
                plugin="kcptun"
                opts=dict(key="world-local-test",crypt="aes-128-gcm",mode="fast2",conn="2",
                          mtu=1200,datashard=8,parityshard=2,nocomp=True,smuxver=2,
                          sndwnd=256,rcvwnd=512,acknodelay=True,streambuf=1048576)
            if kind=="obfs":
                plugin="obfs-local"
                opts=dict(mode="http",host="localhost")
            node.update(plugin=plugin,**{"plugin-opts":opts})
        if kind=="ss-uot" or kind in CARRIERS:
            node.update({"udp-over-tcp":True,"udp-over-tcp-version":2})
        if kind=="ss-mux":
            node.update(smux=dict(enabled=True,protocol="smux",padding=True))
            server.update(multiplex=dict(enabled=True,padding=True))
    else:
        node.update(type=kind,tls=True,sni="localhost",fingerprint=pin)
        login = dict(password=key)
        if kind in ("vmess","vless","tuic"):
            login.update(uuid=uid)
            if kind!="tuic":
                del login["password"]
                node["servername"]=node.pop("sni")
                node["packet-encoding"]="xudp"
        if kind=="vmess":
            node.update(cipher="auto",alterId=0)
        if kind in ("hysteria2","tuic","anytls","trojan"):
            node.pop("tls")
        if kind=="hysteria2":
            node.update(up="12 Mbps", down="12 Mbps")
        if kind=="tuic":
            tls.update(alpn=["h3"])
            node.update(alpn=["h3"])
        node.update(login)
        server.update(type=kind,users=[dict(name="fixture",**login)],tls=tls)
    return node,server


async def connect(port):
    code,rd,wr=await asyncio.wait_for(request(port,25444,ORIGIN),10)
    assert code==0,code
    try:
        for size in (37,131072):
            await asyncio.wait_for(transfer(rd,wr,os.urandom(size)),8)
        return rd,wr
    except BaseException:
        wr.close()
        raise


async def import_chain(args,root,case,nodes):
    # Use the same encoded subscription, render and prepare path as the router.
    def encode(text):
        return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
    links=[]
    for node in reversed(nodes):
        if node["name"]=="Alternate":
            continue
        auth=encode(node["cipher"]+":"+node["password"])
        query={"udp":"1"}
        if node.get("dialer-proxy"):
            query["dialer-proxy"]="P1" if node["name"]=="P2" else node["dialer-proxy"]
        if node.get("plugin"):
            pairs=[]
            for name,value in node["plugin-opts"].items():
                if not isinstance(value,str):
                    value=json.dumps(value,separators=(",",":"))
                pairs.append(f"{name}={value}")
            query.update({"plugin":";".join([node["plugin"],*pairs]),"udp-over-tcp":"1","udp-over-tcp-version":"2"})
        links.append(f"ss://{auth}@{node['server']}:{node['port']}/?{urlencode(query)}#{node['name']}")
    base=root/("links-"+case)
    base.mkdir(mode=0o700)
    folder=base/"profiles"/"home"
    folder.mkdir(parents=True)
    candidate=base/"candidate"
    candidate.mkdir(mode=0o700)
    source=base/"source"
    source.write_text(encode("\n".join(links)))
    rendered=folder/"import-rendered.json"
    subprocess.run([args.core,"profile-v1","render",source,rendered,"rule"],check=True,capture_output=True,timeout=5)
    assert len(json.loads(rendered.read_text())["proxies"])==3
    subprocess.run([args.core,"native-prepare-v1","prepare-candidate",folder,rendered,candidate],check=True,capture_output=True,timeout=5)
    boot=candidate/"boot.json"
    state=json.loads(boot.read_text())
    port=unused_port()
    state.update(listen=f"127.0.0.1:{port}",control_socket=str(base/"link.sock"))
    boot.write_text(json.dumps(state))
    async with child(args.core,[str(boot)],root,"links-"+case,port):
        await greeting(port,ORIGIN)
        _,wr=await connect(port)
        wr.close()
    print("PASS CHAIN IMPORT",case,"SIP003, Base64, render, native prepare, 128 KiB",flush=True)


async def exercise(args,root,peers,lan,kinds):
    case="__".join(kinds)
    nodes=[]
    group=dict(name="Ingress",type="select",proxies=["P1","Alternate","DIRECT"])
    async with AsyncExitStack() as stack:
        for i,(ns,host) in enumerate(peers):
            node,inbound=options(root,kinds[i],host,"P"+str(i+1),24010+i)
            inbounds=[inbound]
            if kinds[i] in CARRIERS:
                plugin=await asyncio.create_subprocess_exec(*ns,args.plugin_peer,kinds[i],
                    f"{host}:{node['port']}",f"127.0.0.1:{inbound['listen_port']}",cwd=root,
                    stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
                stack.push_async_callback(stop,plugin)
            if i==0:
                alternate,other=options(root,"ss" if kinds[i]!="ss" else "socks5",host,"Alternate",24111)
                inbounds.append(other)
                nodes.append(alternate)
            else:
                node["dialer-proxy"]="Ingress" if i==1 else f"P{i}"
            nodes.append(node)
            conf=root/f"{i}.json"
            bind=host if i+1==len(peers) else f"10.77.{85+i}.1"
            conf.write_text(json.dumps(dict(inbounds=inbounds,
                outbounds=[dict(type="direct",tag="hop",inet4_bind_address=bind)],route=dict(final="hop"))))
            proc=await asyncio.create_subprocess_exec(*ns,args.sing_box,"run","-c",conf,
                cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            stack.push_async_callback(stop,proc)
        await asyncio.sleep(.28)
        assert proc.returncode is None, (await proc.stderr.read())[-220:]
        route=root/(case+".json")
        policy="P"+str(len(peers))
        route.write_text(json.dumps({"proxies":nodes,"proxy-groups":[group],"rules":["MATCH,"+policy]}))
        ctl=root/(case+".sock")
        boot=root/(case+"-boot.json")
        port=unused_port()
        boot.write_text(json.dumps(dict(listen=f"127.0.0.1:{port}",control_socket=str(ctl),
            active="test",profiles={"test":route.name},transparent_udp=True,connect_timeout_ms=9000,
            transparent_listen=["127.0.0.1:25679","[::1]:25679"])))
        async def command(*params):
            p=await asyncio.create_subprocess_exec(args.core,"ctl",ctl,*params,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            out,err=await asyncio.wait_for(p.communicate(),4)
            return p.returncode,out
        async with child(args.core,[str(boot)],root,case,port) as core:
            try:
                rd,wr=await connect(port)
            except Exception:
                if core.returncode is None:
                    await asyncio.sleep(.1)
                print("initial connection failed",case,core.returncode,flush=True)
                raise
            try:
                rc,out=await command("connections")
                expected=[f"P{i}" for i in range(len(peers),1,-1)]+["Ingress","P1"]
                assert rc==0 and any(row["chain"]==expected for row in json.loads(out)["connections"]),out[:500]
                assert (await command("select","Ingress","DIRECT"))[0]!=0
                assert (await command("select","Ingress","Alternate"))[0]==0
                await asyncio.wait_for(transfer(rd,wr,os.urandom(8192)),5)
                rd2,wr2=await connect(port)
                wr2.close()
                print("PASS CHAIN",case,"128 KiB, live switch, old flow retained, DIRECT refused",flush=True)
            finally:
                wr.close()
            await greeting(port,ORIGIN)
            print("PASS SERVER-FIRST",case,flush=True)
            await transparent_echo(lan,case,True)
        if kinds[:2]==["ss","ss"] and kinds[-1] in CARRIERS:
            await import_chain(args,root,case,nodes)


async def run(args,root,first):
    certificates(root,"openssl")
    failures=[]
    async with AsyncExitStack() as stack:
        depth=len(args.cases[0].split("__")) if args.cases else 3
        assert 3<=depth<=12
        peers=[(first,PEER)]
        for i in range(depth-1):
            peers.append(await stack.enter_async_context(next_peer(peers[-1][0],i)))
        for i,ns in enumerate([[]]+[p[0] for p in peers[:-1]]):
            for dest in [p[1] for p in peers[i+1:]]+[ORIGIN]:
                assert subprocess.run([*ns,"ip","route","get",dest],capture_output=True).returncode!=0
        print("PASS ISOLATION",depth,"nodes, no direct path to later hops or origin",flush=True)
        async with transparent_network(args,peers[-1][0],sources=(peers[-1][1],)) as lan:
            for name in args.cases or ["ss__trojan__ss","ss__ss__trojan","ss__socks5__socks5",
                "ss__ss__hysteria2","ss__ss__tuic","ss__ss__vmess","ss__ss__vless",
                "ss__ss__anytls","hysteria2__ss__ss","socks5__ss__ss-mux",
                "http__ss-uot__ss-uot","ss__ss__socks5",
                *(("ss__ss__"+k for k in CARRIERS) if args.plugin_peer else ()),
                *(["ss__kcp__hysteria2","ss__mws__ss"] if args.plugin_peer else [])]:
                try:
                    assert len(name.split("__"))==depth
                    await asyncio.wait_for(exercise(args,root,peers,lan,name.split("__")),45)
                except Exception as exc:
                    print("FAIL",name,repr(exc),getattr(exc,"__notes__",[])[:1],flush=True)
                    failures.append(name)
            assert not failures,failures


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for k in ("core","nft","sing-box"):
        parser.add_argument("--"+k,type=lambda s:str(Path(s).resolve(strict=True)),required=True)
    parser.add_argument("--plugin-peer",type=lambda s:str(Path(s).resolve(strict=True)))
    parser.add_argument("cases",nargs="*")
    if not __debug__:
        raise RuntimeError("assertions required")
    with isolated_peer(1500) as enter, tempfile.TemporaryDirectory() as tmp:
        asyncio.run(run(parser.parse_args(),Path(tmp),enter))
