"""Compiled token validation at one-hour boundary with bounded client clock skew."""
import ctypes as c,base64,json,datetime as dt
import sys
dll=c.WinDLL(sys.argv[1])
f=dll.FivMapResponseToNativeXml;f.restype=c.c_long;f.argtypes=[c.c_void_p,c.c_uint32,c.c_char_p,c.c_char_p,c.c_void_p,c.c_void_p,c.c_uint32,c.c_void_p]
epoch=1794550000
expiry=dt.datetime.fromtimestamp(epoch+3600,dt.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
id='a'*32
body=dict(v=1,ok=True,request_id=id,result=dict(subject='urn:firefive:'+'a'*64,tokens=[dict(audience='http://Passport.NET/tb',ticket=base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('='),session_key=base64.b64encode(bytes(range(32))).decode(),type='fip',expires_at=expiry)]))
wire=json.dumps(body,separators=(',',':')).encode()
for offset,accepted in [(0,True),(-2,True),(-119,True),(-121,False),(3599,True),(3600,False),(3601,False)]:
 now=c.c_uint64((epoch+offset+11644473600)*10000000);out=c.create_string_buffer(131072);used=c.c_uint32()
 hr=f(wire,len(wire),id.encode(),b'http://Passport.NET/tb',c.byref(now),out,len(out),c.byref(used))
 print('offset_seconds='+str(offset)+' hr='+hex(hr&0xffffffff)+' expected='+str(accepted))
 assert (hr==0)==accepted
 if not accepted:assert used.value==0 and not out.value
print('PASS clock skew bound: one-hour issuance with up to120s behind, expired/excess-future tokens rejected')
