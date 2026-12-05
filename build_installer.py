"""Assemble both architectures, compile the offline installer and exercise rollback in fixtures."""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
import shutil
import subprocess
import tempfile
import pefile
import ctypes as c

ROOT = Path(__file__).resolve().parent
SRC = ROOT / 'src'
TESTS = ROOT / 'tests'
RESOURCES = ROOT / 'resources'

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--adapters', type=Path, default=ROOT.parent / 'adapters')
parser.add_argument('--inputs', type=Path, default=ROOT / 'inputs')
parser.add_argument('--output-dir', type=Path, default=ROOT / 'build')
parser.add_argument('--adapter-hashes', type=Path, help='independently approved JSON mapping of x86/x64 to rebuilt fiv_adapter.dll SHA-256 digests')
parser.add_argument('--build-only', action='store_true', help='compile and verify the installer without running regression tests')
options = parser.parse_args()
adapters = options.adapters.resolve()
inputs = options.inputs.resolve()
output_dir = options.output_dir.resolve()
payload_dir = adapters / 'payloads'
bridge_source = adapters / 'src/onlineid/fiv_onlineid_cid_bridge.c'
config_source = inputs / 'ppcrlconfig600_firefive_experiment.dll'
config_fallback = output_dir / 'embedded/config-fallback.dll'
original_inputs = (
    'wlidsvc-x86.original.dll', 'wlidsvc-x64.original',
    'onlineid-x86.original.dll', 'onlineid-x64.original.dll',
    'ppcrlconfig600-user-dump.dll', 'FireFiveAvatar.exe',
)
payload_names = ('wlidsvc.dll', 'fiv_adapter.dll', 'Windows.Security.Authentication.OnlineId.dll')
required = [config_source, bridge_source, *(inputs / name for name in original_inputs)]
required.extend(payload_dir / arch / name for arch in ('x86', 'x64') for name in payload_names)
missing = [str(file) for file in required if not file.is_file()]
if missing:
    parser.exit(2, 'Missing build inputs:\n  ' + '\n  '.join(missing) + '\n')
output_dir.mkdir(parents=True, exist_ok=True)
def run(command,name,timeout=120):
    result=subprocess.run(command,cwd=output_dir,capture_output=True,text=True,timeout=timeout)
    if result.returncode:
        print(result.stdout,result.stderr)
        raise RuntimeError(name+' failed')
    print(name,'PASS')
    return result

csc=str(Path(os.environ['WINDIR']) / 'Microsoft.NET/Framework/v4.0.30319/csc.exe')
run([csc,'/nologo','/target:library','/platform:anycpu','/reference:System.Web.Extensions.dll','/out:post_install_signin.dll',str(SRC/'post_install_signin.cs')],'Embedded conditional sign-in component')
signin_sha=hashlib.sha256((output_dir/'post_install_signin.dll').read_bytes()).hexdigest()
def run_signin_tests():
    for architecture in ('anycpu','x86'):
        test='post_install_signin_tests_'+architecture+'.exe'
        run([csc,'/nologo','/target:exe','/platform:'+architecture,'/reference:System.Web.Extensions.dll','/main:SignInTests','/out:'+test,str(SRC/'post_install_signin.cs'),str(TESTS/'post_install_signin_tests.cs')],'Conditional sign-in test build '+architecture)
        print(run([str(output_dir/test)],'Conditional sign-in behavior '+architecture).stdout)
    print(run([sys.executable, str(TESTS/'check_response_clock_skew.py'), str(payload_dir/'x64/fiv_adapter.dll')],'Compiled response clock-skew regression').stdout)
    print(run([sys.executable, str(TESTS/'check_signin_transport.py'), str(SRC/'connected_signin.h'), str(output_dir/'post_install_signin.dll')],'Actual short-bootstrap pipe transport',100).stdout)

# The two historical edits identify the exact Microsoft-signed replacement.
# Never rewrite the signed original. The disposable fallback is also used by
# tests to check migration from the older HTTP-to-HTTPS resource edit.
config_source_sha='da6485b58e58c2b051aa1cf05009240c07642c670053b59d138abbfe60b1647d'
historical_config_fallback_sha='2da2940119c0ec34469308b15ba4ffc19263c33a589f17eb87fef8ce9b738b8b'
native_config_sha='b1eab91db2cb293c153d0cb5ebf1ac3a9d50ac75d050403e8b9e1ec68881bd5f'

def checked_digest(data, expected, label):
    digest=hashlib.sha256(data).hexdigest()
    if digest!=expected:
        raise ValueError(f'{label}: SHA-256 {digest} does not match approved SHA-256 {expected}')
    return digest

def resource_map(path):
    items={}
    with pefile.PE(data=path.read_bytes()) as image:
        for typ in image.DIRECTORY_ENTRY_RESOURCE.entries:
            for name in typ.directory.entries:
                for lang in name.directory.entries:
                    record=lang.data.struct
                    key=(str(typ.name or typ.id),str(name.name or name.id),lang.id)
                    data=image.get_data(record.OffsetToData,record.Size)
                    if key in items or not data or len(data)!=record.Size:
                        raise ValueError(f'{path}: duplicate or invalid PE resource {key}')
                    items[key]=data
    return items

kernel=c.WinDLL('kernel32',use_last_error=True)
kernel.BeginUpdateResourceW.argtypes=[c.c_wchar_p,c.c_int];kernel.BeginUpdateResourceW.restype=c.c_void_p
kernel.UpdateResourceW.argtypes=[c.c_void_p,c.c_void_p,c.c_void_p,c.c_ushort,c.c_void_p,c.c_uint32];kernel.UpdateResourceW.restype=c.c_int
kernel.EndUpdateResourceW.argtypes=[c.c_void_p,c.c_int];kernel.EndUpdateResourceW.restype=c.c_int
config_key=('1000','100',1033)

def write_config_fixture(source, destination, xml):
    shutil.copyfile(source,destination)
    handle=kernel.BeginUpdateResourceW(str(destination),False)
    if not handle:
        raise c.WinError(c.get_last_error())
    buffer=c.create_string_buffer(xml)
    if not kernel.UpdateResourceW(handle,1000,100,1033,buffer,len(xml)):
        error=c.get_last_error()
        kernel.EndUpdateResourceW(handle,True)
        raise c.WinError(error)
    if not kernel.EndUpdateResourceW(handle,False):
        raise c.WinError(c.get_last_error())

checked_digest(config_source.read_bytes(),config_source_sha,config_source)
original_config_resources=resource_map(config_source)
config_xml=original_config_resources[config_key]
if config_xml.count(b'http://firefive.hienob.ir')!=1:
    raise ValueError('Historical PPCRL XML must contain exactly one known HTTP endpoint')
config_xml_patched=config_xml.replace(b'http://firefive.hienob.ir',b'https://firefive.hienob.ir')
config_fallback.parent.mkdir(exist_ok=True)
write_config_fixture(config_source,config_fallback,config_xml_patched)
expected_config_resources=original_config_resources.copy()
expected_config_resources[config_key]=config_xml_patched
if resource_map(config_fallback)!=expected_config_resources:
    raise ValueError('Historical PPCRL fallback changed an unexpected resource')
config_fallback_sha=hashlib.sha256(config_fallback.read_bytes()).hexdigest()

adapter_hashes={
    'x86':'1e7424d9aa3572e4846e95f2da3353d68933d693754b9e0dca6813a4ca6e4bd9',
    'x64':'3fe5a20b9f356eab3a70aec763b718f60554dddf1a57f1360c3a9e8248e22831',
}
if options.adapter_hashes:
    approved=json.loads(options.adapter_hashes.read_text(encoding='utf-8'))
    if not isinstance(approved,dict) or not approved or any(
        arch not in adapter_hashes or not isinstance(digest,str) or not re.fullmatch('[a-fA-F0-9]{64}',digest)
        for arch,digest in approved.items()
    ):
        raise ValueError('--adapter-hashes requires an object mapping x86 and/or x64 to approved SHA-256 digests')
    adapter_hashes.update({arch:digest.lower() for arch,digest in approved.items()})
payloads=[
 ('main32',101,payload_dir/'x86/wlidsvc.dll',0x14c,'adb41b1bf76a5d4dac6bc750c37536fa00a1da968cdf88a1621be5fec2bc9520'),
 ('adapter32',102,payload_dir/'x86/fiv_adapter.dll',0x14c,adapter_hashes['x86']),
 ('onlineid32',103,payload_dir/'x86/Windows.Security.Authentication.OnlineId.dll',0x14c,'5f523c85a24b7862df8123675b90171171d945c725badfd63ccc872ea00f007d'),
 ('main64',201,payload_dir/'x64/wlidsvc.dll',0x8664,'8bd6783c46cdc323baa5b59060fa32799e15b35636132c46c3239b0b5ad94057'),
 ('adapter64',202,payload_dir/'x64/fiv_adapter.dll',0x8664,adapter_hashes['x64']),
 ('worker64',203,inputs/'FireFiveAvatar.exe',0x8664,'e7d14384d1772e7d871d606e4873782980eaf588679f16d858f297b33e1636e4'),
 ('onlineid64',204,payload_dir/'x64/Windows.Security.Authentication.OnlineId.dll',0x8664,'096818bcd37b501ecbc791e3a6b996cc4055bed14fc572c735eef3da927bbd12'),
 ('original32',301,inputs/'wlidsvc-x86.original.dll',0x14c,'25ce0fd799c3f32063e617bb1a16cae03dae21b61a34988805ee621ee2f7a3c0'),
 ('original64',401,inputs/'wlidsvc-x64.original',0x8664,'d702602f278aa7b2a270c867f9ff673950351f15b82cd860fd208a30706b281e'),
 ('onlineidOriginal32',302,inputs/'onlineid-x86.original.dll',0x14c,'7e5753905abac8731d08b3e743fdcf95e01be246bd32c9934a3eea0aa281b4a6'),
 ('onlineidOriginal64',402,inputs/'onlineid-x64.original.dll',0x8664,'65011bba3f778f28abf9d9afe33489ee9d5546e68acafc7d871688e2d2f973f7'),
 ('configFallback',501,config_fallback,0x14c,config_fallback_sha),
 ('configSigned',502,inputs/'ppcrlconfig600-user-dump.dll',0x14c,native_config_sha),
 ('signinComponent',601,output_dir/'post_install_signin.dll',0x14c,signin_sha),
]
manifest=[];values={};rc=['#include <windows.h>','#include "installer-version.rc"','#ifndef MSACC_UNIT_TEST_RESOURCES','1 RT_MANIFEST "installer.manifest"','#else','1 RT_MANIFEST "installer-tests.manifest"','#endif']
for name,identifier,source,machine,expected in payloads:
    data=source.read_bytes()
    actual_sha=checked_digest(data,expected,name)
    with pefile.PE(data=data) as image:
        is_dll=bool(image.FILE_HEADER.Characteristics & 0x2000)
        if (image.FILE_HEADER.Machine!=machine or
                image.OPTIONAL_HEADER.Magic!=(0x20b if machine==0x8664 else 0x10b) or
                is_dll!=(name!='worker64')):
            raise ValueError(f'{name}: unexpected PE machine, format or image type')
        if name=='configSigned':
            certificate=image.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            if certificate.Size<8 or not certificate.VirtualAddress or certificate.VirtualAddress+certificate.Size>len(data):
                raise ValueError('Signed PPCRL configuration has no valid certificate table')
            if config_key not in resource_map(source):
                raise ValueError('Signed PPCRL configuration has no expected XML resource')
    dest=output_dir/'embedded'/ (name+source.suffix)
    dest.parent.mkdir(exist_ok=True)
    if not dest.exists() or dest.read_bytes()!=data:dest.write_bytes(data)
    value='{'+str(identifier)+','+str(len(data))+',{'+','.join('0x'+actual_sha[i:i+2] for i in range(0,64,2))+'}}'
    values[name]=value
    rc.append(str(identifier)+' RCDATA "'+dest.relative_to(output_dir).as_posix()+'"')
    manifest.append({'name':name,'resource':identifier,'bytes':len(data),'sha256':actual_sha,'machine':hex(machine)})
header='/* Generated from version-pinned payloads; no account secrets. */\n'
header+='static const Payload payloads32[]={'+','.join(values[n] for n in ('main32','adapter32','onlineid32'))+'};\n'
header+='static const Payload payloads64[]={'+','.join(values[n] for n in ('main64','adapter64','worker64','onlineid64','onlineid32'))+'};\n'
header+='static const Payload original32='+values['original32']+';\nstatic const Payload original64='+values['original64']+';\n'
header+='static const Payload onlineid_original32='+values['onlineidOriginal32']+';\nstatic const Payload onlineid_original64='+values['onlineidOriginal64']+';\n'
header+='static const Payload signin_component='+values['signinComponent']+';\n'
header+='static const Payload config_fallback='+values['configFallback']+';\n'
header+='static const Payload config_signed='+values['configSigned']+';\n'
header+='static const BYTE config_fallback_source_sha[32]={'+','.join('0x'+config_source_sha[i:i+2] for i in range(0,64,2))+'};\n'
header+='static const BYTE historical_config_fallback[32]={'+','.join('0x'+historical_config_fallback_sha[i:i+2] for i in range(0,64,2))+'};\n'
header+='static const BYTE native_signed_config_sha[32]={'+','.join('0x'+native_config_sha[i:i+2] for i in range(0,64,2))+'};\n'
legacy32='a32ad036f7ec4464ecbf3f801864d5fdf681e94b460acbd6be4cf38cd757bad1'
header+='static const BYTE legacy_patched32_sha[32]={'+','.join('0x'+legacy32[i:i+2] for i in range(0,64,2))+'};\n'
for label,previous in [('previous_patched32_sha','a82e36f3462c8e23e3d219e5121647c518dbe78b53f61c8947c848a523a76d38'),('previous_patched64_sha','7c20bf57f34d7455af13c4b1ffbfbcc7e84bb9abedb2227959890802d064a04b')]:
    header+='static const BYTE '+label+'[32]={'+','.join('0x'+previous[i:i+2] for i in range(0,64,2))+'};\n'
(output_dir/'payloads_generated.h').write_text(header)
(output_dir/'installer.rc').write_text('\n'.join(rc)+'\n')
(output_dir/'PAYLOAD-MANIFEST.json').write_text(json.dumps(manifest,indent=2))
cc='i686-w64-mingw32-clang';windres='i686-w64-mingw32-windres'
run([windres,'-I',str(RESOURCES),'-i','installer.rc','-o','installer-res.o','-O','coff'],'Payload resource compilation')
flags=['-I',str(SRC),'-I',str(output_dir),'-Os','-std=c11','-Wall','-Wextra','-Werror','-Wno-misleading-indentation','-fno-stack-protector','-fno-builtin']
libs=['-lkernel32','-luser32','-lgdi32','-ladvapi32','-lbcrypt','-lcrypt32','-lshell32','-lole32','-lxmllite','-luuid','-lnetapi32','-lwtsapi32','-luserenv','-lmsvcrt']
output=output_dir/'MSACCReviver_0.4.1_EXPERIEMENTAL_WIN81.exe'
run([cc,*flags,'-nostdlib',str(SRC/'installer.c'),'installer-res.o','-Wl,--entry,_MSAccEntry@0','-Wl,--subsystem,windows:6.1','-o',str(output),*libs,subprocess.check_output([cc,'--print-libgcc-file-name'],text=True).strip()],'Combined x86/x64 installer build')
tests_stdout=None
if not options.build_only:
    run_signin_tests()
    run([windres,'-I',str(RESOURCES),'-DMSACC_UNIT_TEST_RESOURCES','-i','installer.rc','-o','installer-test-res.o','-O','coff'],'Test resources (no elevation manifest)')
    for architecture,cc_bridge in [('x86','i686-w64-mingw32-clang'),('x64','x86_64-w64-mingw32-clang')]:
        test='check_onlineid_firefive_cid_bridge_'+architecture+'.exe'
        run([cc_bridge,'-Os','-fms-extensions','-Wall','-Wextra','-Werror','-I',str(bridge_source.parent),str(TESTS/'check_onlineid_firefive_cid_bridge.c'),'-o',test],'Native API bridge test build '+architecture)
        print(run([str(output_dir/test),str(payload_dir/architecture/'Windows.Security.Authentication.OnlineId.dll')],'Actual relocated API bridge '+architecture).stdout)
    run([cc,*flags,'-Wno-unused-function','-Wno-unused-variable',str(TESTS/'native_path_tests.c'),'installer-test-res.o','-o','native_path_tests.exe',*libs],'Native System32 read-only regression build')
    native_path_result=run([str(output_dir/'native_path_tests.exe')],'Native System32 read-only regression')
    print(native_path_result.stdout)
    for architecture,compiler in [('x86','i686-w64-mingw32-clang'),('x64','x86_64-w64-mingw32-clang')]:
        exe='check_authenticated_cid_bridge_'+architecture+'.exe'
        run([compiler,'-Os','-fms-extensions','-Wall','-Wextra','-Werror','-I',str(bridge_source.parent),str(TESTS/'check_authenticated_cid_bridge.c'),'-o',exe],'Authenticated CID test build '+architecture)
        print(run([str(output_dir/exe),str(payload_dir/architecture/'Windows.Security.Authentication.OnlineId.dll')],'Actual authenticated CID bridge '+architecture).stdout)
    run([cc,*flags,'-Wno-unused-function','-Wno-unused-variable','-municode',str(TESTS/'installer_tests.c'),'installer-test-res.o','-o','installer_tests.exe',*libs],'Isolated transaction test build')
    with tempfile.TemporaryDirectory(prefix='MSAccReviver-tests-') as temp:
        fixture=Path(temp)/'fixture-config.dll'
        source=config_source
        synthetic=config_xml.replace(b'https://firefive.hienob.ir',b'https://login.live.com').replace(b'http://firefive.hienob.ir',b'http://login.live.com')
        write_config_fixture(source,fixture,synthetic)
        run([cc,*flags,'-Wno-unused-function','-Wno-unused-variable','-municode',str(TESTS/'config_tests.c'),'installer-test-res.o','-o','config_tests.exe',*libs],'Config patch test build')
        probe=run([str(output_dir/'config_tests.exe'),str(fixture),str(Path(temp)/'config-patched-probe.dll')],'Configuration resource rewrite test')
        print(probe.stdout)
        real_probe=run([str(output_dir/'config_tests.exe'),str(source),str(Path(temp)/'collected-config-patched.dll')],'Collected VM configuration regression test')
        print(real_probe.stdout)
        user_dump=inputs/'ppcrlconfig600-user-dump.dll'
        assert hashlib.sha256(user_dump.read_bytes()).hexdigest()=='b1eab91db2cb293c153d0cb5ebf1ac3a9d50ac75d050403e8b9e1ec68881bd5f'
        user_patched=Path(temp)/'user-dump-patched.dll'
        dump_probe=run([str(output_dir/'config_tests.exe'),str(user_dump),str(user_patched)],'Exact newly supplied config regression')
        print(dump_probe.stdout)
        patched_fixture=Path(temp)/'config-patched-probe.dll'
        before=resource_map(fixture);after=resource_map(patched_fixture);key=('1000','100',1033)
        assert before.keys()==after.keys()
        assert all(before[k]==after[k] for k in before if k!=key),'An unrelated resource changed'
        expected=synthetic.replace(b'https://login.live.com',b'https://firefive.hienob.ir').replace(b'http://login.live.com',b'https://firefive.hienob.ir')
        if patched_fixture.read_bytes()==user_dump.read_bytes():
            print('Known historical edit resolves directly to signed original PASS')
        else:
            assert after[key]==expected,'Non-endpoint XML bytes changed'
        fallback_resources=resource_map(config_fallback);original_config_resources=resource_map(config_source)
        assert fallback_resources[key]==config_xml_patched
        assert fallback_resources.keys()==original_config_resources.keys()
        assert all(fallback_resources[k]==original_config_resources[k] for k in fallback_resources if k!=key)
        print('Exact-version fallback: endpoint XML and unrelated resource preservation PASS')
        assert (Path(temp)/'collected-config-patched.dll').read_bytes()==user_dump.read_bytes(),'Known old edited config must be replaced by exact signed original'
        assert user_patched.read_bytes()==user_dump.read_bytes(),'Signed native config must remain byte-for-byte unchanged'
        print('Exact signed config preservation, including full signature bytes PASS')
        user_second=Path(temp)/'user-dump-idempotent.dll'
        run([str(output_dir/'config_tests.exe'),str(user_patched),str(user_second)],'Exact user config idempotency')
        assert user_patched.read_bytes()==user_second.read_bytes()
        print('Actual user dump: signed configuration preserved exactly PASS')
        second_fixture=Path(temp)/'config-idempotent.dll'
        run([str(output_dir/'config_tests.exe'),str(patched_fixture),str(second_fixture)],'Config idempotency test')
        if hashlib.sha256(patched_fixture.read_bytes()).hexdigest()==config_fallback_sha:
            assert second_fixture.read_bytes()==user_dump.read_bytes(),'Historical edited fallback must migrate to signed original'
        else:
            assert patched_fixture.read_bytes()==second_fixture.read_bytes(),'Already-correct PE bytes changed'
        print('Unrelated resources, XML/signature bytes, paths/queries and byte-for-byte idempotency PASS')
        run([cc,*flags,'-Wno-unused-function','-Wno-unused-variable','-municode',str(TESTS/'ui_tests.c'),'installer-test-res.o','-o','ui_tests.exe',*libs],'Hidden UI regression build')
        ui=run([str(output_dir/'ui_tests.exe'),temp],'Hidden original-UI geometry/font/popup tests')
        print(ui.stdout)
        source_text=(SRC/'installer.c').read_text()
        assert 'WM_SETFONT' not in source_text and 'BS_AUTOCHECKBOX' not in source_text
        assert 'dpiAware' not in (RESOURCES/'installer.manifest').read_text()
        result=run([str(output_dir/'installer_tests.exe'),temp,str(fixture),str(user_dump)],'Isolated install/revert/failure/recovery tests',180)
        print(result.stdout)
        tests_stdout=result.stdout
        # Full transaction/rollback suite against the exact user-supplied config,
        # in another isolated directory with mock service control.
        actual_suite=Path(temp)/'actual-config-transactions';actual_suite.mkdir()
        actual_tests=run([str(output_dir/'installer_tests.exe'),str(actual_suite),str(user_dump),str(user_dump)],'Exact user config install/revert/rollback suite',180)
        tests_stdout+='\nExact user config:\n'+actual_tests.stdout
pe=pefile.PE(str(output));assert pe.FILE_HEADER.Machine==0x14c
imports={entry.dll.decode().lower() for entry in pe.DIRECTORY_ENTRY_IMPORT}
assert not any(x in imports for x in ('ucrtbase.dll','msvcrt.dll','vcruntime140.dll'))
resources={key:data for key,data in resource_map(output).items() if key[0]=='10'}
expected_resources={('10',str(item['resource']),1033) for item in manifest}
if set(resources)!=expected_resources:
    raise ValueError('Unexpected installer payload resource IDs or languages')
for item in manifest:
    data=resources['10',str(item['resource']),1033]
    if len(data)!=item['bytes']:
        raise ValueError(f"{item['name']}: embedded resource size mismatch")
    checked_digest(data,item['sha256'],item['name'])
report={'output':str(output),'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),'bytes':output.stat().st_size,
        'version':'0.4.1','no_refresh_program_or_shortcut':True,'signin_component':'embedded sign-in component verified by SHA-256',
        'launcher_architecture':'x86 with native x64 payload selection','imports':sorted(imports),
        'embedded_resources_verified':len(manifest),'transaction_tests':tests_stdout,
        'windows81_install_or_signin_tested':False,'deployed':False}
(output_dir/'BUILD-REPORT.json').write_text(json.dumps(report,indent=2))
print(json.dumps({'output':str(output),'sha256':report['sha256'],'bytes':report['bytes'],'deployed':False},indent=2))
