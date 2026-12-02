using System;
using System.Runtime.InteropServices;
using FireFive;
internal static class SignInTests {
    private sealed class Fake:InstallSignIn.Services {
        internal string connected="synthetic-user@firefive.hienob.ir",entered;
        internal int prompts,authorizations,updates,lastError,accountChecks;
        internal bool cancel,badFirst,failGrant,failNative,switchAccount,failVerification,zeroOnPrompt=true;
        internal string order="";
        internal override string ConnectedAccount(string sam,string sid){
            accountChecks++;
            if(sam!="synthetic-sam"||sid!="synthetic-sid")throw new Exception("Verification lost the session identity");
            if(accountChecks>1&&failVerification)throw new COMException("Synthetic verification failure");
            return accountChecks>1&&switchAccount?"other-user@firefive.hienob.ir":connected;
        }
        internal override int Prompt(IntPtr user,IntPtr password,int error){
            for(int i=0;i<1024;i++)if(Marshal.ReadByte(password,i)!=0)zeroOnPrompt=false;
            prompts++;lastError=error;
            if(cancel||prompts>2)return 1223;
            string name=entered??"synthetic-user@firefive.hienob.ir";
            for(int i=0;i<1024;i++)Marshal.WriteByte(user,i,0);
            for(int i=0;i<name.Length;i++)Marshal.WriteInt16(user,i*2,(short)name[i]);
            const string synthetic="synthetic-password";
            for(int i=0;i<synthetic.Length;i++)Marshal.WriteInt16(password,i*2,(short)synthetic[i]);
            return 0;
        }
        internal override void AuthorizeProfile(string name,IntPtr password){
            authorizations++;order+="A";
            if(Marshal.PtrToStringUni(password)!="synthetic-password")throw new Exception("Credential not passed to grant");
            if(badFirst&&authorizations==1)throw new InstallSignIn.BadCredentials();
            if(failGrant)throw new COMException("Synthetic grant failure",unchecked((int)0x80070005));
        }
        internal override void UpdateNativeIdentity(string name,IntPtr password){
            updates++;order+="N";
            if(Marshal.PtrToStringUni(password)!="synthetic-password")throw new Exception("Credential not passed to native sign-in");
            if(failNative)throw new COMException("Synthetic native failure",unchecked((int)0x80070032));
        }
    }
    private static void Check(bool test,string message){if(!test)throw new Exception(message);}
    private static int Run(Fake fake){return InstallSignIn.RunCore(fake,"synthetic-user@firefive.hienob.ir","synthetic-sam","synthetic-sid");}
    public static int Main(){
        foreach(string account in new string[]{null,"other@example.com","other-user@firefive.hienob.ir","user@firefive.hienob.ir.evil"}){
            var fake=new Fake{connected=account};Check(Run(fake)==1&&fake.prompts==0&&fake.authorizations==0&&fake.updates==0,"Unrecognized/mismatched account must not prompt or mutate");
        }
        var success=new Fake();Check(Run(success)==0&&success.prompts==1&&success.order=="AN"&&success.zeroOnPrompt&&success.accountChecks==2,"Successful grant and native update verify the same interactive account once");
        var cancel=new Fake{cancel=true};Check(Run(cancel)==1223&&cancel.authorizations==0&&cancel.updates==0,"Cancel must not change account");
        var wrongUser=new Fake{entered="other-user@firefive.hienob.ir"};Check(Run(wrongUser)==1223&&wrongUser.authorizations==0&&wrongUser.updates==0&&wrongUser.lastError==2202,"Credentials for another account must not be used");
        var wrongPassword=new Fake{badFirst=true};Check(Run(wrongPassword)==0&&wrongPassword.prompts==2&&wrongPassword.order=="AAN"&&wrongPassword.lastError==1326&&wrongPassword.zeroOnPrompt,"Bad password must retry only after another user submission, with cleared buffers");
        var failedGrant=new Fake{failGrant=true};Check(Run(failedGrant)==unchecked((int)0x80070005)&&failedGrant.updates==0,"A failed grant must not claim success or perform native logon");
        var failedNative=new Fake{failNative=true};Check(Run(failedNative)==unchecked((int)0x80070032)&&failedNative.order=="AN","A failed native update must remain a failure");
        foreach(var changed in new[]{new Fake{switchAccount=true},new Fake{failVerification=true}}){
            Check(Run(changed)==InstallSignIn.VerificationFailed&&changed.prompts==1&&changed.accountChecks==2&&changed.order=="AN","Post-sign-in account switch or lookup failure must fail verification without retry");
        }
        Check(InstallSignIn.CanonicalAccount("MicrosoftAccount\\Synthetic-User@firefive.hienob.ir")=="synthetic-user@firefive.hienob.ir","Windows provider prefix/case normalization");
        Check(InstallSignIn.CanonicalAccount("synthetic-user@firefive.hienob.ir.evil")==null,"Foreign suffix must not be recognized");
        Console.WriteLine("PASS conditional sign-in: account binding, skip, cancel, relogin, grant-before-native update, exact errors and one post-sign-in verification");
        return 0;
    }
}
