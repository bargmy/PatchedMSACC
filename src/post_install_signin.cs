using System;
using System.IO;
using System.Net;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Reflection;
using Microsoft.Win32;
[assembly:AssemblyVersion("0.4.1.0")]
[assembly:AssemblyFileVersion("0.4.1.0")]

namespace FireFive {
    // Loaded from the installer's verified embedded resource into memory.
    // No executable or shortcut is installed. After a successful sign-in the
    // password is stored user-scope DPAPI in the user's hive so /maintain
    // /logon (impersonating that user) can silently renew the account after a
    // restart. Only that user's context can decrypt it; old machine-scope
    // blobs remain decryptable by SYSTEM/administrators.
    public static class InstallSignIn {
        internal abstract class Services {
            internal abstract string ConnectedAccount(string sam,string expectedSid);
            internal abstract int Prompt(IntPtr user,IntPtr password,int error);
            internal abstract void AuthorizeProfile(string name,IntPtr password);
            internal abstract void UpdateNativeIdentity(string name,IntPtr password);
            /* Optional: persist the credential for silent relogin. Default no-op
             * so tests and alternate hosts never write a secret. */
            internal virtual void SaveCredential(string name,byte[] password){}
        }
        internal sealed class BadCredentials:Exception {}
        internal const int VerificationFailed=unchecked((int)0xA004F501u);
        private static void Clear(IntPtr buffer){if(buffer!=IntPtr.Zero)for(int i=0;i<1024;i++)Marshal.WriteByte(buffer,i,0);}
        /* Copy the NUL-terminated UTF-16 password before UpdateNativeIdentity
         * wipes the native buffer. */
        private static byte[] PasswordBytes(IntPtr password){
            int n=0;while(n<512&&Marshal.ReadInt16(password,n*2)!=0)n++;
            byte[] bytes=new byte[(n+1)*2];Marshal.Copy(password,bytes,0,bytes.Length);return bytes;
        }
        internal static string CanonicalAccount(string name){
            if(name==null)return null;
            name=name.Trim().ToLowerInvariant();
            if(name.StartsWith("microsoftaccount\\",StringComparison.Ordinal))name=name.Substring(17);
            if(name.StartsWith("firefive\\",StringComparison.Ordinal))name=name.Substring(9);
            return Regex.IsMatch(name,@"\A[a-z0-9_.-]{3,32}@firefive\.hienob\.ir\z")?name:null;
        }
        internal static int RunCore(Services services,string expected,string sam,string sid){
            string account=CanonicalAccount(expected);
            if(account==null)return unchecked((int)0x80070057u);
            if(CanonicalAccount(services.ConnectedAccount(sam,sid))!=account)return 1;
            IntPtr user=IntPtr.Zero,password=IntPtr.Zero;byte[] savedPassword=null;
            try {
                user=Marshal.AllocHGlobal(1024);password=Marshal.AllocHGlobal(1024);
                int error=0;
                for(;;){
                    Clear(user);Clear(password);
                    for(int i=0;i<account.Length;i++)Marshal.WriteInt16(user,i*2,(short)account[i]);
                    int prompt=services.Prompt(user,password,error);
                    if(prompt==1223)return 1223;
                    if(prompt!=0)return unchecked((int)(0x80070000u|(uint)prompt));
                    string entered=Marshal.PtrToStringUni(user);
                    if(entered!=null&&entered.IndexOf('@')<0)entered+="@firefive.hienob.ir";
                    if(CanonicalAccount(entered)!=account){error=2202;continue;}
                    try {
                        services.AuthorizeProfile(account,password);
                        // This is the correction, not just an accepted dialog:
                        // install the submitted credential and perform native logon.
                        savedPassword=PasswordBytes(password);
                        services.UpdateNativeIdentity(account,password);
                        services.SaveCredential(account,savedPassword);
                        break;
                    }catch(BadCredentials){Clear(password);error=1326;}
                }
                Clear(password);
                try{return CanonicalAccount(services.ConnectedAccount(sam,sid))==account?0:VerificationFailed;}
                catch{return VerificationFailed;}
            }catch(Exception failure){return Marshal.GetHRForException(failure);}
            finally{
                if(savedPassword!=null){Array.Clear(savedPassword,0,savedPassword.Length);savedPassword=null;}
                Clear(password);Clear(user);
                if(password!=IntPtr.Zero)Marshal.FreeHGlobal(password);
                if(user!=IntPtr.Zero)Marshal.FreeHGlobal(user);
            }
        }
        public static int Run(string argument){
            try{string[] args=argument.Split('|');if(args.Length!=3)return unchecked((int)0x80070057u);return RunCore(new WindowsServices(),args[0],args[2],args[1]);}
            catch(Exception failure){return Marshal.GetHRForException(failure);}
        }
        public static int Check(string argument){
            try{string[] args=argument.Split('|');if(args.Length!=3)return 0;string account=new WindowsServices().ConnectedAccount(args[2],args[1]);return account!=null&&account==CanonicalAccount(args[0])?1:0;}
            catch{return 0;}
        }
        private sealed class WindowsServices:Services {
            [StructLayout(LayoutKind.Sequential)]private struct User24 {public int internet;public uint flags;public IntPtr provider,principal,sid;}
            [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]private struct PromptInfo {public int size;public IntPtr owner;public string message,caption;public IntPtr banner;}
            [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]private static extern uint NetUserGetInfo(string server,string name,uint level,out IntPtr data);
            [DllImport("netapi32.dll")]private static extern uint NetApiBufferFree(IntPtr data);
            [DllImport("credui.dll",CharSet=CharSet.Unicode)]private static extern int CredUIPromptForCredentialsW(ref PromptInfo info,string target,IntPtr reserved,int error,IntPtr user,int userCount,IntPtr password,int passwordCount,ref bool save,int flags);
            [DllImport("wlidcli.dll",ExactSpelling=true)]private static extern int Initialize(ref Guid app,uint version,uint flags);
            [DllImport("wlidcli.dll",ExactSpelling=true)]private static extern int Uninitialize();
            [DllImport("wlidcli.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]private static extern int CreateIdentityHandle(string user,uint flags,out IntPtr identity);
            [DllImport("wlidcli.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]private static extern int SetCredential(IntPtr identity,string type,IntPtr value);
            [DllImport("wlidcli.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]private static extern int LogonIdentity(IntPtr identity,string policy,uint flags);
            [DllImport("wlidcli.dll",ExactSpelling=true)]private static extern int CloseIdentityHandle(IntPtr identity);
            [StructLayout(LayoutKind.Sequential)]private struct DataBlob{public int cbData;public IntPtr pbData;}
            [DllImport("crypt32.dll",SetLastError=true,CharSet=CharSet.Unicode)]private static extern bool CryptProtectData(ref DataBlob input,string description,IntPtr entropy,IntPtr reserved,IntPtr prompt,int flags,ref DataBlob output);
            [DllImport("kernel32.dll")]private static extern IntPtr LocalFree(IntPtr memory);
            /* Diagnostic only: status/flags, never the account name, password or tokens.
             * Written as the signed-in user to %LOCALAPPDATA%\FireFive\signin.log. */
            private static void Diag(string text){
                try{
                    string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"FireFive");
                    Directory.CreateDirectory(dir);
                    File.AppendAllText(Path.Combine(dir,"signin.log"),DateTime.UtcNow.ToString("o")+" "+text+Environment.NewLine);
                }catch{}
            }
            /* User-scope DPAPI: only this user's context can decrypt it.
             * /maintain /logon impersonates the logged-on user first. */
            internal override void SaveCredential(string name,byte[] password){
                if(String.IsNullOrEmpty(name)||password==null||password.Length==0)return;
                DataBlob input=new DataBlob();input.cbData=password.Length;input.pbData=Marshal.AllocHGlobal(password.Length);
                try{
                    Marshal.Copy(password,0,input.pbData,password.Length);
                    DataBlob output=new DataBlob();
                    if(!CryptProtectData(ref input,"FireFive",IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0,ref output))return;
                    try{
                        byte[] blob=new byte[output.cbData];Marshal.Copy(output.pbData,blob,0,output.cbData);
                        using(RegistryKey key=Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\MSAccReviver")){
                            key.SetValue("CredentialAccount",name,RegistryValueKind.String);
                            key.SetValue("CredentialBlob",blob,RegistryValueKind.Binary);
                        }
                    }finally{if(output.pbData!=IntPtr.Zero)LocalFree(output.pbData);}
                }finally{if(input.pbData!=IntPtr.Zero)Marshal.FreeHGlobal(input.pbData);}
            }
            internal override string ConnectedAccount(string sam,string expectedSid){
                IntPtr data=IntPtr.Zero;
                if(String.IsNullOrEmpty(sam)||String.IsNullOrEmpty(expectedSid))return null;
                using(WindowsIdentity current=WindowsIdentity.GetCurrent()){
                    if(current.User==null||current.User.Value!=expectedSid)return null;
                    if(NetUserGetInfo(null,sam,24,out data)!=0)return null;
                    try{
                        User24 user=(User24)Marshal.PtrToStructure(data,typeof(User24));
                        if(user.internet==0||user.sid==IntPtr.Zero||new SecurityIdentifier(user.sid).Value!=expectedSid)return null;
                        string provider=Marshal.PtrToStringUni(user.provider);
                        if(!String.Equals(provider,"MicrosoftAccount",StringComparison.OrdinalIgnoreCase)&&!String.Equals(provider,"FireFive",StringComparison.OrdinalIgnoreCase))return null;
                        return CanonicalAccount(Marshal.PtrToStringUni(user.principal));
                    }finally{NetApiBufferFree(data);}
                }
            }
            internal override int Prompt(IntPtr user,IntPtr password,int error){
                PromptInfo info=new PromptInfo();info.size=Marshal.SizeOf(typeof(PromptInfo));info.caption="FireFive";
                info.message="Sign in to finish updating this account and allow Windows apps to read your FireFive account ID and profile.";
                bool save=false;return CredUIPromptForCredentialsW(ref info,"FireFive account",IntPtr.Zero,error,user,512,password,512,ref save,0x4008a);
            }
            private static void Ascii(Stream stream,string text){foreach(char c in text)stream.WriteByte((byte)c);}
            private static void JsonUnit(Stream stream,char value){const string hex="0123456789abcdef";Ascii(stream,"\\u");for(int shift=12;shift>=0;shift-=4)stream.WriteByte((byte)hex[(value>>shift)&15]);}
            internal override void AuthorizeProfile(string name,IntPtr password){
                string id=Guid.NewGuid().ToString("N");
                using(MemoryStream body=new MemoryStream()){
                    try{
                        Ascii(body,"{\"v\":1,\"op\":\"auth.authorize_profile\",\"request_id\":\""+id+"\",\"request\":{\"login\":\"");
                        foreach(char c in name)JsonUnit(body,c);Ascii(body,"\",\"password\":\"");
                        bool ended=false;for(int i=0;i<512;i++){char c=(char)(ushort)Marshal.ReadInt16(password,i*2);if(c==0){ended=true;break;}JsonUnit(body,c);}
                        if(!ended)throw new InvalidDataException();Ascii(body,"\"}}");
                        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
                        HttpWebRequest request=(HttpWebRequest)WebRequest.Create("https://firefive.hienob.ir/fip/v1/rpc");
                        request.Method="POST";request.ContentType="application/json; charset=utf-8";request.Accept="application/json";request.UserAgent="FireFive/0.4.1";
                        request.Headers["X-FireFive-Version"]="1";request.Headers["X-FireFive-Request-Id"]=id;
                        request.Timeout=25000;request.ReadWriteTimeout=25000;request.AllowAutoRedirect=false;request.ContentLength=body.Length;
                        using(Stream output=request.GetRequestStream())output.Write(body.GetBuffer(),0,(int)body.Length);
                        HttpWebResponse received;
                        try{received=(HttpWebResponse)request.GetResponse();}
                        catch(WebException failure){received=failure.Response as HttpWebResponse;if(received==null){Diag("authorize network hr=0x"+Marshal.GetHRForException(failure).ToString("x8")+" status="+failure.Status);throw;}}
                        using(HttpWebResponse response=received)using(StreamReader reader=new StreamReader(response.GetResponseStream(),Encoding.UTF8)){
                            char[] text=new char[4097];int used=0,n;
                            while(used<text.Length&&(n=reader.Read(text,used,text.Length-used))>0)used+=n;
                            if(used>4096)throw new InvalidDataException();
                            Dictionary<string,object> result;
                            try{result=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(new string(text,0,used));}
                            catch(Exception){throw new COMException("Invalid response from FireFive",unchecked((int)0x8007000Du));}
                            if(result==null)throw new COMException("Empty response from FireFive",unchecked((int)0x8007000Du));
                            bool correlated=result.ContainsKey("request_id")&&id.Equals(result["request_id"]);
                            var fault=result.ContainsKey("error")?result["error"] as Dictionary<string,object>:null;
                            if(correlated&&fault!=null&&fault.ContainsKey("code")&&"invalid_credentials".Equals(fault["code"]))throw new BadCredentials();
                            var profile=result.ContainsKey("result")?result["result"] as Dictionary<string,object>:null;
                            Diag("authorize http="+(int)response.StatusCode+" correlated="+correlated+
                                 " ok="+(result.ContainsKey("ok")?result["ok"]:"missing")+
                                 " result="+(profile==null?"missing":"present")+
                                 " profile_access="+(profile!=null&&profile.ContainsKey("profile_access")?profile["profile_access"]:"missing")+
                                 " fault="+(fault!=null&&fault.ContainsKey("code")?fault["code"]:"none"));
                            if(response.StatusCode!=HttpStatusCode.OK||!correlated||!result.ContainsKey("ok")||!true.Equals(result["ok"])||profile==null||!profile.ContainsKey("profile_access")||!true.Equals(profile["profile_access"]))throw new COMException("Profile permission was not granted",unchecked((int)0x80070005u));
                        }
                    }finally{Array.Clear(body.GetBuffer(),0,body.GetBuffer().Length);}
                }
            }
            internal override void UpdateNativeIdentity(string name,IntPtr password){
                bool initialized=false;IntPtr identity=IntPtr.Zero;
                try{
                    Guid app=new Guid("17c49163-c0ac-4be1-bd69-0906fb2a2a43");
                    Marshal.ThrowExceptionForHR(Initialize(ref app,1,0));initialized=true;
                    Marshal.ThrowExceptionForHR(CreateIdentityHandle(name,0,out identity));
                    Marshal.ThrowExceptionForHR(SetCredential(identity,"ps:password",password));Clear(password);
                    Marshal.ThrowExceptionForHR(LogonIdentity(identity,"MBI_SSL",0));
                }catch(Exception failure){Diag("native identity hr=0x"+Marshal.GetHRForException(failure).ToString("x8"));throw;}
                finally{if(identity!=IntPtr.Zero)CloseIdentityHandle(identity);if(initialized)Uninitialize();}
            }
        }
    }
}

