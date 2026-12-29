"""Real TCP, UDP and DNS requests for logical Mihomo outbounds."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
from world_core_udp_wire import endpoint
from world_protocol_interop import (PEER, CLIENT, ORIGIN, ORIGIN_SERVER, child, request, stop,
                                    transfer, unused_port, isolated_peer, transparent_network)

DIRECT = "192.0.2.88"
REJECT = "192.0.2.89"
IP = "198.51.100.19"
QUERY = bytes.fromhex("ca8501000001000000000000") + b"\x05world\x04test\x00\x00\x01\x00\x01"

async def test(args, root, enter):
    subprocess.run([*enter,"ip","addr","add",DIRECT+"/32","dev","lo"],check=True)
    subprocess.run(["ip","route","add",DIRECT+"/32","via",PEER],check=True)
    server = await asyncio.create_subprocess_exec(*enter,"python3","-c",ORIGIN_SERVER,DIRECT,CLIENT,
                                                  stdout=subprocess.PIPE)
    def resolve(transport, packet, client):
        assert packet[12:12+len(QUERY)-12] == QUERY[12:]
        transport.sendto(packet[:2]+struct.pack("!5H",0x8180,1,1,0,0)+QUERY[12:]
                         +bytes.fromhex("c00c00010001000000000004")+socket.inet_aton(IP),client)
    try:
        assert await server.stdout.readline() == b"ready\n"
        async with endpoint("127.0.0.1", resolve) as dns, transparent_network(args,enter,sources=()) as lan:
            doc = {
                "dns":{"enable":True,"ipv6":False,"use-system-hosts":False,
                       "nameserver":[f"127.0.0.1:{dns.port}"]},
                "proxies":[{"name":"local-dns","type":"dns"},{"name":"deny","type":"reject"},
                           {"name":"output","type":"direct"},{"name":"again","type":"rematch",
                           "target-rematch-name":"allowed","target-sub-rule":"secondary"},
                           {"name":"block","type":"rematch","target-rematch-name":"blocked"}],
                "sub-rules":{"secondary":["REMATCH-NAME,allowed,output","MATCH,deny"]},
                "rules":["REMATCH-NAME,blocked,deny",f"IP-CIDR,{DIRECT}/32,again",
                         f"IP-CIDR,{REJECT}/32,block","MATCH,local-dns"]}
            (root/"route.json").write_text(json.dumps(doc))
            port=unused_port()
            boot=root/"boot.json"
            boot.write_text(json.dumps(dict(listen=f"127.0.0.1:{port}",control_socket=str(root/"sock"),
                active="test",profiles={"test":"route.json"},transparent_udp=True,
                transparent_listen=["127.0.0.1:25679","[::1]:25679"])))
            async with child(args.core,[str(boot)],root,"local",port):
                code,rd,wr=await request(port,25444,DIRECT)
                assert code==0,code
                await transfer(rd,wr,os.urandom(131072))
                wr.close()
                print("PASS REMATCH sub-rule -> named DIRECT",flush=True)
                code,_,wr=await request(port,25444,REJECT)
                wr.close()
                assert code!=0
                print("PASS REMATCH label -> named REJECT",flush=True)
                code,rd,wr=await request(port,25444,ORIGIN)
                assert code==0,code
                for _ in range(2):
                    wr.write(struct.pack("!H",len(QUERY))+QUERY)
                    answer=await rd.readexactly(int.from_bytes(await rd.readexactly(2),"big"))
                    assert answer[:2]==QUERY[:2] and socket.inet_aton(IP) in answer
                wr.close()
                print("PASS named DNS TCP x2",flush=True)
                check = """import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(5)
packet=bytes.fromhex(sys.argv[1])
target=(sys.argv[2],25444)
s.sendto(packet,target)
reply,src=s.recvfrom(2048)
assert src==target and reply[:2]==packet[:2] and socket.inet_aton(sys.argv[3]) in reply
"""
                client=await asyncio.create_subprocess_exec(*lan,"python3","-c",check,QUERY.hex(),ORIGIN,IP)
                assert await client.wait()==0
                print("PASS named DNS TPROXY UDP",flush=True)
    finally:
        await stop(server)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for key in ["core","nft"]:
        p.add_argument("--"+key,required=True,type=lambda v:str(Path(v).resolve(strict=True)))
    args=p.parse_args()
    with tempfile.TemporaryDirectory() as folder,isolated_peer(1500) as enter:
        asyncio.run(asyncio.wait_for(test(args,Path(folder),enter),26))
