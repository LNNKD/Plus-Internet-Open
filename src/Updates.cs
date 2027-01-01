using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Net.Http;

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
    const string Api="https://api.github.com/repositories/1520442516/releases/";
    const long Max=180L*1024*1024;
    sealed class Metadata {
        public string tag_name {get;set;}
        public bool? draft {get;set;}
        public bool? prerelease {get;set;}
        public Asset[] assets {get;set;}
    }
    sealed class Asset {
        public string name {get;set;}
        public long id {get;set;}
        public long size {get;set;}
        public string digest {get;set;}
    }
    // Public releases only. Never load GitHub credentials or follow arbitrary redirects.
    static void Get(string resource,Stream output,long maximum,int timeout){
        var uri=new Uri(Api+resource);
        using(var client=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,UseDefaultCredentials=false}))
        using(var stop=new CancellationTokenSource(timeout)){
            client.Timeout=TimeSpan.FromMilliseconds(timeout);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("PlusInternetOpen/"+Label);
            client.DefaultRequestHeaders.Accept.ParseAdd(resource=="latest"?"application/vnd.github+json":"application/octet-stream");
            for(int i=0;i<5;i++){
                if(uri.Scheme!="https"||!uri.IsDefaultPort||uri.UserInfo!=""||
                    (uri.IdnHost!="api.github.com"&&uri.IdnHost!="github.com"&&uri.IdnHost!="release-assets.githubusercontent.com"))
                    throw new InvalidDataException();
                using(var response=client.GetAsync(uri,HttpCompletionOption.ResponseHeadersRead,stop.Token).GetAwaiter().GetResult()){
                    if((int)response.StatusCode>=300&&(int)response.StatusCode<400&&response.Headers.Location!=null){
                        uri=new Uri(uri,response.Headers.Location);continue;
                    }
                    response.EnsureSuccessStatusCode();
                    if(response.Content.Headers.ContentLength>maximum)throw new InvalidDataException();
                    using(var stream=response.Content.ReadAsStreamAsync().GetAwaiter().GetResult())
                    using(stop.Token.Register(stream.Dispose)){
                        byte[] b=new byte[65536];int n;long total=0;
                        while((n=stream.Read(b,0,b.Length))>0){
                            if((total+=n)>maximum)throw new InvalidDataException();
                            output.Write(b,0,n);
                        }
                        stop.Token.ThrowIfCancellationRequested();
                        return;
                    }
                }
            }
        }
        throw new IOException();
    }
    internal static Release Parse(string text,Version current){
        var meta=Settings.Json().Deserialize<Metadata>(text);
        if(meta==null||meta.draft!=false||meta.prerelease!=false||meta.assets==null||
            !Regex.IsMatch(meta.tag_name??"",@"\Av[0-9]+\.[0-9]+\.[0-9]+\z"))throw new InvalidDataException();
        var ver=Version.Parse(meta.tag_name.Substring(1)+".0");
        if(ver<=current)return null;
        var files=meta.assets.Where(a=>a!=null&&a.name=="PlusInternet.exe").ToArray();
        if(files.Length!=1)throw new InvalidDataException();
        var file=files[0];
        if(file.id<=0||file.size<=0||file.size>Max||!Regex.IsMatch(file.digest??"",@"\Asha256:[0-9a-f]{64}\z"))
            throw new InvalidDataException();
        return new Release{Version=ver,Asset=file.id,Size=file.size,Digest=file.digest.Substring(7)};
    }
    internal static Release Latest(Version current){
        using(var result=new MemoryStream()){
            Get("latest",result,1024*1024,25000);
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
            try{Get("assets/"+r.Asset,f,r.Size,240000);}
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
