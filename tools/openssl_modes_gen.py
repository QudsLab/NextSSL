import subprocess, json, hashlib, sys
CIPH = {  # ours: (openssl prefix, key, block)
 'aes-128':('AES-128',16,16),'aes-192':('AES-192',24,16),'aes-256':('AES-256',32,16),
 'aria-128':('ARIA-128',16,16),'aria-192':('ARIA-192',24,16),'aria-256':('ARIA-256',32,16),
 'camellia-128':('CAMELLIA-128',16,16),'camellia-192':('CAMELLIA-192',24,16),'camellia-256':('CAMELLIA-256',32,16),
 'sm4':('SM4',16,16),'3des':('DES-EDE3',24,8),'des':('DES',8,8),'idea':('IDEA',16,8)}
MODES = {'cbc':'-CBC','ecb':'-ECB','cfb':'-CFB','cfb8':'-CFB8','ofb':'-OFB','ctr':'-CTR','cts':'-CBC-CTS'}
def det(tag, n): 
    out=b''; i=0
    while len(out)<n: out+=hashlib.sha256(f'{tag}/{i}'.encode()).digest(); i+=1
    return out[:n]
vec=[]; skipped=[]
for c,(pre,kl,bl) in CIPH.items():
    for m,suf in MODES.items():
        name = pre+suf
        if c=='3des' and m=='ecb': name='DES-EDE3-ECB'
        lens = [bl*3] if m in ('cbc','ecb') else [1, bl, 2*bl+5] if m!='cts' else [bl, bl+1, 3*bl+7]
        ivs = [det(f'{c}{m}iv',bl)]
        if m=='ctr':
            ivs.append(bytes(bl//2)+b'\xff'*(bl//2)); ivs.append(b'\xff'*bl)
        ok=True
        for L in lens:
            for iv in ivs:
                k=det(f'{c}{m}k',kl); pt=det(f'{c}{m}p{L}',L)
                args=['openssl','enc','-e','-'+name.lower(),'-K',k.hex(),'-nopad','-nosalt','-provider','legacy','-provider','default']
                if m!='ecb': args+=['-iv',iv.hex()]
                r=subprocess.run(args,input=pt,capture_output=True)
                if r.returncode!=0 or (m!='ctr' and m not in ('cfb','cfb8','ofb') and m!='cts' and len(r.stdout)!=L) :
                    ok=False; skipped.append((c,m,r.stderr.decode()[:80].strip())); break
                d={'spec':f'{m}({c})','key':k.hex(),'pt':pt.hex(),'ct':r.stdout.hex()}
                if m!='ecb': d['iv']=iv.hex()
                vec.append(d)
            if not ok: break
print(len(vec),'vectors'); 
for s in skipped: print('skip',s)
json.dump({'source':'OpenSSL 3.5.6 (MSYS2 mingw64) `openssl enc -e -<cipher> -nopad -nosalt -K -iv`, default+legacy provider. Keys/IVs/plaintexts are SHA-256 of fixed labels; CTR also uses IVs 0..0ff..ff and ff..ff to check the full-block counter carry. Generator: kat_work note in README.','vectors':vec},open(sys.argv[1],'w'),indent=1)
