"""Decodes a Cisco Packet Tracer .pkt file into its XML text."""
import sys, zlib, struct
T0=[[0x8,1,7,0xD,6,0xF,3,2,0,0xB,5,9,0xE,0xC,0xA,4],[0xE,0xC,0xB,8,1,2,3,5,0xF,4,0xA,6,7,0,9,0xD],[0xB,0xA,5,0xE,6,0xD,9,0,0xC,8,0xF,3,2,4,7,1],[0xD,7,0xF,4,1,2,6,0xE,9,0xB,3,0,8,5,0xC,0xA]]
T1=[[2,8,0xB,0xD,0xF,7,6,0xE,3,1,9,4,0,0xA,0xC,5],[1,0xE,2,0xB,4,0xC,3,7,6,0xD,0xA,5,0xF,9,0,8],[4,0xC,7,5,1,6,9,0xA,0,0xE,0xD,8,2,0xB,3,0xF],[0xB,9,5,1,0xC,3,0xD,0xE,6,4,7,0xF,2,0,8,0xA]]
def mkq(t):
    r=[]
    for x in range(256):
        a,b=x>>4,x&15
        for i in (0,2):
            a,b = a^b, (a ^ ((b>>1)|((b&1)<<3)) ^ ((8*a)&15))
            a,b = t[i][a], t[i+1][b]
        r.append(16*b+a)
    return r
q0,q1=mkq(T0),mkq(T1)
def gm(a,b,p):
    r=0
    while b:
        if b&1: r^=a
        a<<=1
        if a&256: a^=p
        b>>=1
    return r
MDS=[[1,0xEF,0x5B,0x5B],[0x5B,0xEF,0xEF,1],[0xEF,0x5B,1,0xEF],[0xEF,1,0xEF,0x5B]]
RS=[[1,0xA4,0x55,0x87,0x5A,0x58,0xDB,0x9E],[0xA4,0x56,0x82,0xF3,0x1E,0xC6,0x68,0xE5],[2,0xA1,0xFC,0xC1,0x47,0xAE,0x3D,0x19],[0xA4,0x55,0x87,0x5A,0x58,0xDB,0x9E,3]]
rol=lambda x,n:((x<<n)|(x>>(32-n)))&0xffffffff
def h(X,L0,L1):
    y=list(X.to_bytes(4,'little'))
    o=[q1[q0[q0[y[0]]^L1[0]]^L0[0]], q0[q0[q1[y[1]]^L1[1]]^L0[1]], q1[q1[q0[y[2]]^L1[2]]^L0[2]], q0[q1[q1[y[3]]^L1[3]]^L0[3]]]
    z=[0]*4
    for i in range(4):
        for j in range(4): z[i]^=gm(MDS[i][j],o[j],0x169)
    return int.from_bytes(bytes(z),'little')
class TF:
    def __init__(s,key):
        M=[key[i:i+4] for i in range(0,16,4)]
        S=[]
        for i in range(2):
            m=key[8*i:8*i+8]; w=[]
            for r in range(4):
                v=0
                for c in range(8): v^=gm(RS[r][c],m[c],0x14D)
                w.append(v)
            S.append(bytes(w))
        s.K=[]
        for i in range(20):
            A=h(2*i*0x01010101,M[0],M[2]); B=rol(h((2*i+1)*0x01010101,M[1],M[3]),8)
            s.K+=[(A+B)&0xffffffff, rol((A+2*B)&0xffffffff,9)]
        s.g=[[h(x<<(8*b),S[1],S[0]) for x in range(256)] for b in range(4)]
        z=h(0,S[1],S[0])
        # per-byte tables: remove constant contribution of other bytes
        tabs=[]
        for b in range(4):
            col=[]
            for x in range(256):
                y=[0,0,0,0]; y[b]=x
                o=[q1[q0[q0[y[0]]^S[0][0]]^S[1][0]], q0[q0[q1[y[1]]^S[0][1]]^S[1][1]], q1[q1[q0[y[2]]^S[0][2]]^S[1][2]], q0[q1[q1[y[3]]^S[0][3]]^S[1][3]]]
                v=bytes(gm(MDS[i][b],o[b],0x169) for i in range(4))
                col.append(int.from_bytes(v,'little'))
            tabs.append(col)
        s.t=tabs
    def G(s,x):
        t=s.t
        return t[0][x&255]^t[1][(x>>8)&255]^t[2][(x>>16)&255]^t[3][x>>24]
    def enc(s,p):
        K=s.K
        R=[v^K[i] for i,v in enumerate(struct.unpack('<4I',p))]
        a,b,c,d=R
        for r in range(16):
            T0_=s.G(a); T1_=s.G(rol(b,8))
            F0=(T0_+T1_+K[2*r+8])&0xffffffff; F1=(T0_+2*T1_+K[2*r+9])&0xffffffff
            c2=rol(c^F0,31); d2=rol(d,1)^F1
            a,b,c,d=c2,d2,a,b
        out=[c,d,a,b]
        return struct.pack('<4I',*[out[i]^K[i+4] for i in range(4)])
assert TF(bytes(16)).enc(bytes(16)).hex().upper()=="9F589F5CF6122C32B6BFEC2F2AE8C35A"
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def dbl(b):
    n=int.from_bytes(b,'big')<<1
    if n>>128: n^=(1<<128)^0x87
    return n.to_bytes(16,'big')
def cmac(c,m):
    k1=dbl(c.enc(bytes(16))); k2=dbl(k1)
    blocks=[m[i:i+16] for i in range(0,len(m),16)] or [b'']
    last=blocks[-1]
    last = xor(last,k1) if len(last)==16 else xor(last+b'\x80'+bytes(15-len(last)),k2)
    x=bytes(16)
    for bl in blocks[:-1]: x=c.enc(xor(x,bl))
    return c.enc(xor(x,last))

def decode(pkt_path):
    with open(pkt_path, 'rb') as f:
        data = f.read()
    L = len(data)
    s1=bytes(data[L-1-i]^((L-i*L)&255) for i in range(L))
    c=TF(bytes([137])*16)
    ctr=int.from_bytes(cmac(c,bytes(16)+bytes([16])*16),'big')
    ct=s1[:-16]; out=bytearray()
    for i in range(0,len(ct),16):
        out+=xor(ct[i:i+16],c.enc(ctr.to_bytes(16,'big'))); ctr=(ctr+1)%(1<<128)
    n=len(out)
    s3=bytes(out[i]^((n-i)&255) for i in range(n))
    xml=zlib.decompress(s3[4:])
    return xml
