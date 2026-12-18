// Windows files do not provide POSIX permission bits. Create a private directory
// for new profiles only and validate ownership and access before each secret read.
// Paths are data, never interpolated into shell code.
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
const checkAcl=String.raw`
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User
$p=$env:SREBI_FILE
if ($env:SREBI_ACTION -eq 'create-directory' -and !(Test-Path -LiteralPath $p)) {
  $new=New-Object Security.AccessControl.DirectorySecurity
  $new.SetOwner($me)
  $new.SetAccessRuleProtection($true,$false)
  $rule=[Security.AccessControl.FileSystemAccessRule]::new($me,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $new.AddAccessRule($rule)
  [void][IO.Directory]::CreateDirectory($p,$new)
}
$item=Get-Item -Force -LiteralPath $p
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'link'}
$a=Get-Acl -LiteralPath $p
if ($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $me.Value -or !$a.Access.Count) {throw 'owner'}
foreach ($rule in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
  if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @($me.Value,'S-1-5-18','S-1-5-32-544')) {throw 'acl'}
}
`;
const keyScript=String.raw`
Add-Type -AssemblyName System.Security
$file=[IO.Path]::Combine($p,'device.dpapi')
$scope=[Security.Cryptography.DataProtectionScope]::CurrentUser
$entropy=[Text.Encoding]::ASCII.GetBytes($env:SREBI_ID)
if ($env:SREBI_ACTION -eq 'create-key') {
  $bytes=New-Object byte[] 32
  $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
  try {$rng.GetBytes($bytes)} finally {$rng.Dispose()}
  $sealed=[Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,$scope)
  $fd=[IO.File]::Open($file,[IO.FileMode]::CreateNew)
  try {$fd.Write($sealed,0,$sealed.Length); $fd.Flush($true)} finally {$fd.Dispose()}
}
if ((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'link'}
$raw=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file),$entropy,$scope)
if ($raw.Length -ne 32 -or ![Console]::IsOutputRedirected) {throw 'invalid'}
[Console]::OpenStandardOutput().Write($raw,0,32)
`;
export function windowsPrivate(file,action='check',id=''){
 if(process.platform!=='win32')throw Error('Windows only');
 const {SystemRoot,USERPROFILE,LOCALAPPDATA,APPDATA,TEMP,TMP}=process.env;
 const exe=join(SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
 const result=spawnSync(exe,['-NoLogo','-NonInteractive','-NoProfile','-Command',checkAcl+(id?keyScript:'')],{
  windowsHide:true,timeout:20000,maxBuffer:4096,stdio:['ignore','pipe','ignore'],
  env:{SystemRoot,USERPROFILE,LOCALAPPDATA,APPDATA,TEMP,TMP,SREBI_FILE:file,SREBI_ACTION:action,SREBI_ID:id}
 });
 if(result.status!==0||result.stdout.length!==(id?32:0))throw Error('Windows 사용자 전용 저장소를 확인해 주세요.');
 return result.stdout;
}
