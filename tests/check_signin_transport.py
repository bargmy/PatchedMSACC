"""Exercise the exact bounded bootstrap and pipe loader without a login UI."""
from pathlib import Path
import os,re,json,hashlib,base64,subprocess,sys,tempfile
header, component = map(Path, sys.argv[1:])
source=header.read_text()
start=source.index('if(!append_wide(script,8192,');end=source.index('))goto done;',start)
block=source[start:end+2].replace('FIREFIVE_SIGNIN_METHOD','L"Check"')
values={'pipe_short':'MSAccReviver-'+('b'*32),'digest':hashlib.sha256(component.read_bytes()).hexdigest(),'argument64':base64.b64encode('nobody@firefive.hienob.ir|S-1-0-0|nobody'.encode('utf-16le')).decode()}
def concat(value):
 if value.startswith('L"'):return ''.join(json.loads(v[1:]) for v in re.findall(r'L"(?:[^"\\]|\\.)*"',value))
 return values[value]
loader=''.join(concat(v) for v in re.findall(r'append_wide\(script,8192,(L"(?:[^"\\]|\\.)*"(?:\s+L"(?:[^"\\]|\\.)*")*|\w+)\)',block))
assert "$t.GetMethod('Check')" in loader
start=source.index('if(!append_wide(encoded,22000,');end=source.index('||!join_path(shell',start)
bootstrap=''.join(concat(v) for v in re.findall(r'append_wide\(encoded,22000,(L"(?:[^"\\]|\\.)*"|\w+)\)',source[start:end]))
assert 'NamedPipeClientStream' in bootstrap
system=Path(os.environ['WINDIR'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
command='"'+str(system)+'" -NoProfile -NonInteractive -STA -WindowStyle Hidden -Command "'+bootstrap+'"'
assert len(command)<1024
ps=r"""$ErrorActionPreference='Stop'
$p=New-Object IO.Pipes.NamedPipeServerStream('PIPE',[IO.Pipes.PipeDirection]::Out)
try {
$bs=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('BOOT64'))
$c=Start-Process 'HOST' -ArgumentList '-NoProfile','-NonInteractive','-STA','-WindowStyle','Hidden','-Command',('"'+$bs+'"') -PassThru -WindowStyle Hidden
$p.WaitForConnection()
$s=[Text.Encoding]::Unicode.GetBytes([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('LOADER')))
$b=[IO.File]::ReadAllBytes('DLLPATH')
$w=New-Object IO.BinaryWriter($p);$w.Write([int]$s.Length);$w.Write($s);$w.Write([int]$b.Length);$w.Write($b);$w.Flush();$p.WaitForPipeDrain();$w.Dispose()
$c.WaitForExit();if($c.ExitCode -ne 0){throw ('component check failed: '+$c.ExitCode)}
'PASS short bootstrap and protected-transport loader; in-memory DLL hash/assembly check, unknown account returns without UI'
} finally {$p.Dispose()}
"""
ps=ps.replace('PIPE',values['pipe_short']).replace('BOOT64',base64.b64encode(bootstrap.encode('utf-16le')).decode()).replace('LOADER',base64.b64encode(loader.encode('utf-16le')).decode()).replace('DLLPATH',str(component).replace(chr(39), chr(39)*2))
for host in [system,Path(os.environ['WINDIR'])/'SysWOW64/WindowsPowerShell/v1.0/powershell.exe']:
 if not host.exists():continue
 with tempfile.TemporaryDirectory(prefix='FF-transport-') as temp:
  script=Path(temp)/'check.ps1';script.write_text(ps.replace('HOST',str(host)))
  r=subprocess.run([str(system),'-NoProfile','-ExecutionPolicy','Bypass','-File',str(script)],capture_output=True,text=True,timeout=45)
  if r.returncode:raise RuntimeError(r.stdout+r.stderr)
  print(str(host)+': '+r.stdout.strip())
print('PASS CreateProcessWithTokenW command length '+str(len(command))+' < 1024')
