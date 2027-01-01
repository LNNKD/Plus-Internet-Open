using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

internal sealed class Release {
    internal Version Version;
    internal long Asset,Size;
    internal string Digest;
    public string Label {get{return Version.ToString(3);}}
}

internal static class Updates {
    internal static readonly Version Current=Assembly.GetExecutingAssembly().GetName().Version;
    internal static string Label {get{return Current.ToString(3);}}
    internal static readonly string Launcher=Environment.GetEnvironmentVariable("PLUS_OPEN_LAUNCHER");
    const string Api="api --hostname github.com repositories/1520442516/releases/";
    const long Max=180L*1024*1024;
    internal static string Cli {
        get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"GitHub CLI","gh.exe");}
    }
    // Read only the fixed repository ID. No credential lookup or shell expansion in the app.
    static void Get(string args,Stream output,long maximum,int timeout){
        var info=new ProcessStartInfo(Cli,Api+args){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,
            RedirectStandardOutput=true,RedirectStandardError=true,
            WorkingDirectory=Path.GetDirectoryName(Cli)
        };
        info.EnvironmentVariables["GH_PROMPT_DISABLED"]="1";
        info.EnvironmentVariables["GH_NO_UPDATE_NOTIFIER"]="1";
        info.EnvironmentVariables["NO_COLOR"]="1";
        using(var p=Process.Start(info)){
            p.StandardInput.Close();
            p.BeginErrorReadLine();
            using(var watchdog=new System.Threading.Timer(o=>{try{if(!p.HasExited)p.Kill();}catch{}},null,timeout,-1)){
                try{
                    byte[] b=new byte[65536];int n;long total=0;
                    var stream=p.StandardOutput.BaseStream;
                    while((n=stream.Read(b,0,b.Length))>0){
                        if((total+=n)>maximum)throw new InvalidDataException();
                        output.Write(b,0,n);
                    }
                    p.WaitForExit();
                    if(p.ExitCode!=0)throw new IOException();
                }finally{if(!p.HasExited)p.Kill();}
            }
        }
    }
    internal static Release Parse(string text,Version current){
        string[] v=text.TrimEnd('\r','\n').Replace("\r","").Split('\n');
        if(v.Length<3||v[1]!="false"||v[2]!="false"||!Regex.IsMatch(v[0],@"^v[0-9]+\.[0-9]+\.[0-9]+$"))throw new InvalidDataException();
        var ver=Version.Parse(v[0].Substring(1)+".0");
        if(ver<=current)return null;
        Release found=null;
        for(int i=3;i+3<v.Length;i+=4){
            if(v[i]!="PlusInternet.exe")continue;
            if(found!=null||!Regex.IsMatch(v[i+3],"^sha256:[0-9a-f]{64}$"))throw new InvalidDataException();
            found=new Release{Version=ver,Asset=long.Parse(v[i+1]),Size=long.Parse(v[i+2]),Digest=v[i+3].Substring(7)};
            if(found.Asset<=0||found.Size<=0||found.Size>Max)throw new InvalidDataException();
        }
        if(found==null)throw new InvalidDataException();
        return found;
    }
    internal static Release Latest(Version current){
        using(var result=new MemoryStream()){
            Get("latest --jq \".tag_name, .draft, .prerelease, (.assets[] | .name,.id,.size,.digest)\"",result,65536,25000);
            return Parse(Encoding.UTF8.GetString(result.ToArray()),current);
        }
    }
    internal static void Verify(string path,Release r){
        using(var f=File.OpenRead(path))using(var sha=SHA256.Create()){
            if(f.Length!=r.Size||!String.Equals(BitConverter.ToString(sha.ComputeHash(f)).Replace("-",""),r.Digest,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
            if(AssemblyName.GetAssemblyName(path).Version!=r.Version||FileVersionInfo.GetVersionInfo(path).ProductName!="Plus Internet Open")throw new InvalidDataException();
        }
    }
    internal static string Download(Release r,string directory){
        var path=Path.Combine(directory,".plus-"+Guid.NewGuid().ToString("N")+".exe");
        using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
            try{Get("assets/"+r.Asset+" -H Accept:application/octet-stream",f,r.Size,240000);}
            catch{f.Close();Discard(path);throw;}
        }
        try{Verify(path,r);return path;}catch{Discard(path);throw;}
    }
    internal static void Discard(string file){
        if(!String.IsNullOrEmpty(file))try{File.Delete(file);}catch(IOException){}catch(UnauthorizedAccessException){}
    }
    internal static bool Run(string path,string arg){
        using(var p=Process.Start(new ProcessStartInfo(path,arg){WorkingDirectory=Path.GetDirectoryName(path),UseShellExecute=false})){
            if(!p.WaitForExit(35000)){p.Kill();return false;}
            return p.ExitCode==0;
        }
    }
    internal static void Swap(string target,string staged,Func<bool> start){
        string backup=staged+".previous";
        File.Replace(staged,target,backup);
        try{
            if(!start())throw new IOException();
        }catch{
            File.Replace(backup,target,null);
            throw;
        }
        Discard(backup);
    }
    internal static void Apply(string staged,Release r){
        if(!File.Exists(Launcher)||r.Version<=Current||AssemblyName.GetAssemblyName(Launcher).Version!=Current||
            FileVersionInfo.GetVersionInfo(Launcher).ProductName!="Plus Internet Open"||
            (File.GetAttributes(Launcher)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
        Verify(staged,r);
        if(!Run(staged,"--probe"))throw new IOException();
        Verify(staged,r);
        Swap(Launcher,staged,()=>Run(Launcher,"--updated"));
    }
}
