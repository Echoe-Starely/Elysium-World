"""Exercise two local mesh endpoints, a real World process and a separate LAN."""
import argparse
import asyncio
import ipaddress
import json
import os
from pathlib import Path
import tempfile
from world_protocol_interop import (PEER, child, isolated_peer, stop, transparent_network, transparent_echo,
                                    unused_port, request, transfer)
from world_extended_interop import greeting

async def run(args, enter, root):
    os.environ["WORLD_TEST_NETNS"] = "1"
    if args.kind == "zerotier":
        os.environ["WORLD_NETWORK_STATE_DIR"] = str(root / "networks")
        (root/"networks").mkdir(mode=0o700)
    else:
        os.environ.pop("WORLD_NETWORK_STATE_DIR", None)
    peer = await asyncio.create_subprocess_exec(*enter, args.peer, cwd=root,
                                               stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.STDOUT)
    try:
        async with asyncio.timeout(35):
            while True:
                line = await peer.stdout.readline()
                assert line, "peer exited before overlay was ready"
                if line.startswith(b"ready "):
                    break
                print(line.decode().strip()[:180], flush=True)
        _, ip, *network = line.decode().split()
        ip = str(ipaddress.IPv4Address(ip))
        print("READY", args.kind, ip, flush=True)
        node = dict(type=args.kind, name="Overlay", udp=True)
        if args.kind=="tailscale":
            node.update({"control-url":"http://"+PEER+":24442", "auth-key":"tskey-auth-fixture",
                         "hostname":"world", "ephemeral":True})
        else:
            node.update({"network":network[0],"planet":"test-planet","primary-port":24241})
        (root/"route.json").write_text(json.dumps({"proxies":[node],"rules":["MATCH,Overlay"]}))
        port = unused_port()
        boot = root/"boot.json"
        boot.write_text(json.dumps(dict(listen=f"127.0.0.1:{port}",connect_timeout_ms=20000,
            control_socket=str(root/"boot.sock"),policy_state_file=str(root/"policy.json"),
            profiles={"test":"route.json"},active="test",
            transparent_listen=["127.0.0.1:25679","[::1]:25679"],transparent_udp=True)))
        async with transparent_network(args,enter,sources=(),origin=ip) as lan:
            async with child(args.core,[str(boot)],root,args.kind,port):
                for i in range(2):
                    code,rd,wr = await asyncio.wait_for(request(port,25444,ip),23)
                    try:
                        assert code==0,code
                        await asyncio.wait_for(transfer(rd,wr,os.urandom(131072)),10)
                    finally:
                        wr.close()
                print("PASS SOCKS",args.kind,"2 x 131072",flush=True)
                await greeting(port,ip)
                print("PASS SERVER-FIRST",args.kind,flush=True)
                await transparent_echo(lan,args.kind,True,origin=ip)
                if args.kind == "tailscale":
                    directory = root / "policy.networks"
                    assert directory.stat().st_mode & 0o777 == 0o700
                    assert (directory / "tailscale").is_dir()
                    print("PASS private mesh directory adjacent to policy", flush=True)
    finally:
        await stop(peer)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for flag in ("core","nft","peer"):
        parser.add_argument("--"+flag,type=lambda s:str(Path(s).resolve(strict=True)),required=True)
    parser.add_argument("kind",choices=("tailscale","zerotier"))
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as folder,isolated_peer(1500) as enter:
        asyncio.run(run(args,enter,Path(folder)))
