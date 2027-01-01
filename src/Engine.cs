using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Map=System.Collections.Generic.Dictionary<string,object>;

public class Rule {
    public string id,name,kind,via;
    public string[] values;
    public bool enabled;
}
public class Profile {public string id,name; public bool russianSites,musicDirect; public Rule[] entries;}
public class Presets {public string activeId; public Profile[] profiles;}
public class Direct {public Direct[] rules;public string[] domain_suffix;}
public class Settings {
    public List<Feed> Feeds=new List<Feed>();
    public int FeedIndex,ServerIndex;
    // The installation secret stays inside the encrypted profile. Never send it to the UI.
    public string DeviceSeed;
    internal string DeviceId(Uri source){
        if(String.IsNullOrEmpty(DeviceSeed)){
            DeviceSeed=Guid.NewGuid().ToString("N");
            try{Save();}catch{DeviceSeed=null;throw;}
        }
        using(var mac=new HMACSHA256(Encoding.UTF8.GetBytes(DeviceSeed))){
            var key=source.IdnHost.ToLowerInvariant()+":"+source.Port.ToString(CultureInfo.InvariantCulture);
            return BitConverter.ToString(mac.ComputeHash(Encoding.UTF8.GetBytes("PlusInternetOpen/1/"+key))).Replace("-","").ToLowerInvariant();
        }
    }
    internal void ClearServers(bool forgetSubscriptions){
        // Commit the new list before exposing it to the UI. A failed save keeps the old list intact.
        var next=(Settings)MemberwiseClone();
        next.Feeds=forgetSubscriptions?new List<Feed>():Feeds.Where(f=>f.Url!=null).Select(f=>f.WithoutNodes()).ToList();
        next.FeedIndex=next.ServerIndex=0;
        next.Save();
        Feeds=next.Feeds;FeedIndex=ServerIndex=0;
    }
    internal void RepairFeeds(){
        var active=Feeds.ElementAtOrDefault(FeedIndex);
        var selected=active==null?null:active.Nodes.ElementAtOrDefault(ServerIndex);
        foreach(var f in Feeds)Import.RemoveNotices(f);
        Feeds.RemoveAll(f=>f.Url==null&&f.Nodes.Count==0);
        if(active==null||active.Nodes.Count==0)active=Feeds.FirstOrDefault(f=>f.Nodes.Count>0);
        FeedIndex=Math.Max(0,Feeds.IndexOf(active));
        ServerIndex=active==null?0:Math.Max(0,active.Nodes.IndexOf(selected));
    }
    public bool Tun=true,Split=true,RussianVpn=false,Minimize=true,AutoUpdate=true;
    public int Port=2080;
    public string CustomVpn="",CustomDirect="";
    public Presets Routing;
    public Map Appearance=Import.M("sidebarStyle","floating","sidebarCollapsed",true);
    public Rule[] Rules {get{return Routing.profiles.First(p=>p.id==Routing.activeId).entries;}}
    public static string Resource(string name){
        using(var r=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream(name)))return r.ReadToEnd();
    }
    public static JavaScriptSerializer Json(){return new JavaScriptSerializer{MaxJsonLength=32000000};}
    public static Settings Fresh(){
        var routing=Json().Deserialize<Presets>(Resource("presets"));
        var p=routing.profiles[0];p.id=routing.activeId="main";p.name="Основной";
        int i=0;foreach(var e in p.entries)e.id="preset"+(++i);
        return new Settings{Routing=routing};
    }
    internal static string TestPath=null;
    static string FileName {get{return TestPath??Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PlusInternetOpen","profiles.dat");}}
    public static Settings Load(){
        if(!File.Exists(FileName))return Fresh();
        var raw=ProtectedData.Unprotect(File.ReadAllBytes(FileName),null,DataProtectionScope.CurrentUser);
        var settings=Json().Deserialize<Settings>(Encoding.UTF8.GetString(raw));
        settings.RepairFeeds();return settings;
    }
    public void Save(){
        string file=FileName;Directory.CreateDirectory(Path.GetDirectoryName(file));
        byte[] raw=Encoding.UTF8.GetBytes(Json().Serialize(this));
        var enc=ProtectedData.Protect(raw,null,DataProtectionScope.CurrentUser);
        string tmp=file+"."+Guid.NewGuid().ToString("N");
        File.WriteAllBytes(tmp,enc);
        if(File.Exists(file))File.Replace(tmp,file,null);else File.Move(tmp,file);
    }
}
public class Engine:Import {
    static readonly string[] Russian=Settings.Json().Deserialize<Direct>(Settings.Resource("direct")).rules[0].domain_suffix;
    public static string Binary=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"sing-box.exe");
    public static void CheckFiles(){
        foreach(var pair in new[]{new[]{Binary,"3D017D140F8036ABBADB1D66DA82511A79DB26312E46B2DF03F19EC89F5CEC1F"},
            new[]{Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"wintun.dll"),"E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"}}){
            using(var sha=SHA256.Create())using(var file=File.OpenRead(pair[0]))
                if(BitConverter.ToString(sha.ComputeHash(file)).Replace("-","")!=pair[1])throw new InvalidDataException();
        }
    }
    static void AddRules(List<Map> routes,List<Map> dns,IEnumerable<string> input,string tag,bool tun){
        var domains=new List<string>();var processes=new List<string>();var paths=new List<string>();var ips=new List<string>();
        foreach(string value in input){
            string v=value.Trim(); if(v=="")continue;
            if(v.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)){
                v=v.Replace('\\','/');
                if(v.Contains("/"))paths.Add("(?i)(?:^|[\\\\/])"+String.Join("[\\\\/]",v.Split('/').Select(Regex.Escape))+"$");
                else processes.Add(v);continue;
            }
            IPAddress ip;string[] parts=v.Split('/');
            if(IPAddress.TryParse(parts[0],out ip)){
                int bits=ip.GetAddressBytes().Length*8;
                if(parts.Length>2||parts.Length==2&&(int.Parse(parts[1])>bits||int.Parse(parts[1])<0))throw new FormatException();
                ips.Add(parts.Length==1?v+"/"+bits:v);continue;
            }
            if(v.StartsWith("*."))v=v.Substring(2);
            string d=new IdnMapping().GetAscii(v.TrimStart('.')).ToLowerInvariant();
            if(Uri.CheckHostName(d)!=UriHostNameType.Dns)throw new FormatException();
            domains.Add(v.StartsWith(".")?"."+d:d);
        }
        if(domains.Count>0){
            routes.Add(M("domain_suffix",domains,"outbound",tag));
            dns.Add(M("domain_suffix",domains,"server",tag=="vpn"?"remote":"local"));
        }
        if(ips.Count>0)routes.Add(M("ip_cidr",ips,"outbound",tag));
        if(tun&&processes.Count>0)routes.Add(M("process_name",processes,"outbound",tag));
        if(tun&&paths.Count>0)routes.Add(M("process_path_regex",paths,"outbound",tag));
    }
    static readonly string[] Music={
        "Яндекс Музыка.exe","Яндекс.Музыка.exe","Yandex Music.exe","YandexMusic.exe",
        "music.yandex.net","music.yandex.ru","music.yandex.com","music.yandex.by","music.yandex.kz",
        "strm.yandex.net","strm.yandex.ru"
    };
    const string MusicCdn=@"^cloudcdn-[a-z0-9-]+\.cdn\.yandex\.net$";
    static string[] Values(string s){return s.Split(new[]{'\n','\r',','},StringSplitOptions.RemoveEmptyEntries);}
    // The TUN has an IPv6 gateway even on IPv4-only Wi-Fi. Only count real uplinks.
    internal static bool HasIPv6Uplink(){
        try{
            foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()){
                if(nic.OperationalStatus!=OperationalStatus.Up||nic.NetworkInterfaceType==NetworkInterfaceType.Loopback||
                    nic.NetworkInterfaceType==NetworkInterfaceType.Tunnel||nic.Name=="PlusOpen")continue;
                var ip=nic.GetIPProperties();
                if(ip.GatewayAddresses.Any(g=>g.Address.AddressFamily==AddressFamily.InterNetworkV6)&&
                    ip.UnicastAddresses.Any(a=>a.Address.AddressFamily==AddressFamily.InterNetworkV6&&
                        (a.Address.GetAddressBytes()[0]&0xe0)==0x20))return true;
            }
            return false;
        }catch(NetworkInformationException){return true;}
    }
    public static string Config(Settings c,Node n,Map metrics=null,bool? ipv6Uplink=null){
        var routes=new List<Map>{M("action","sniff","timeout","300ms"),M("protocol","dns","action","hijack-dns"),M("ip_is_private",true,"outbound","direct")};
        var dns=new List<Map>();
        // Explicit per-profile exception takes precedence over broad app and region rules.
        if(c.Routing.profiles.First(p=>p.id==c.Routing.activeId).musicDirect){
            // Chromium can use AAAA and HTTPS hints even with prefer_ipv4. The app also
            // contacts shared authentication and static hosts over its direct process rule.
            if(c.Tun&&!(ipv6Uplink??HasIPv6Uplink())){
                dns.Add(M("domain_suffix",new[]{"yandex.ru","yandex.net","yandex.com","yandex.kz","yandex.by","ya.ru","yastatic.net"},
                    "query_type",new[]{"AAAA","HTTPS","SVCB"},"action","predefined","rcode","NOERROR"));
            }
            AddRules(routes,dns,Music,"direct",c.Tun);
            routes.Add(M("domain_regex",new[]{MusicCdn},"outbound","direct"));
            dns.Add(M("domain_regex",new[]{MusicCdn},"server","local"));
        }
        AddRules(routes,dns,Values(c.CustomDirect),"direct",c.Tun);
        AddRules(routes,dns,Values(c.CustomVpn),"vpn",c.Tun);
        if(c.Split)foreach(var tag in new[]{"direct","vpn"})
            AddRules(routes,dns,c.Rules.Where(r=>r.enabled&&r.via==tag).SelectMany(r=>r.values),tag,c.Tun);
        AddRules(routes,dns,Russian,c.RussianVpn?"vpn":"direct",c.Tun);
        if(c.Split&&!routes.Any(r=>S(r,"outbound")=="vpn"))throw new InvalidOperationException("Выберите сайты или приложения для VPN.");
        Map inbound=c.Tun?
            M("type","tun","interface_name","PlusOpen","address",new[]{"172.28.91.1/30","fdcb:8d23:af71::1/126"},"mtu",1400,"auto_route",true,"strict_route",true,"stack","mixed"):
            M("type","mixed","listen","127.0.0.1","listen_port",c.Port);
        var config=M("log",M("level","warn"),
            "dns",M("servers",new[]{M("type","udp","tag","local","server","1.1.1.1"),M("type","https","tag","remote","server","1.1.1.1","detour","vpn","tls",M("enabled",true,"server_name","cloudflare-dns.com"))},
                "rules",dns,"final",c.Split?"local":"remote","reverse_mapping",true,"strategy","prefer_ipv4"),
            "inbounds",new[]{inbound},"outbounds",new[]{n.Outbound,M("type","direct","tag","direct")},
            "route",M("auto_detect_interface",true,"default_domain_resolver","local","rules",routes,"final",c.Split?"direct":"vpn"));
        if(metrics!=null)config["experimental"]=metrics;
        return Settings.Json().Serialize(config);
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern IntPtr CreateJobObject(IntPtr attr,string name);
    [DllImport("kernel32.dll")]static extern bool SetInformationJobObject(IntPtr job,int kind,IntPtr data,uint size);
    [DllImport("kernel32.dll")]static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr handle);
    static IntPtr job;
    public static void InitJob(){
        if(job!=IntPtr.Zero)return;
        var h=CreateJobObject(IntPtr.Zero,null);
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION, x64, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        var data=Marshal.AllocHGlobal(144);
        try{
            Marshal.Copy(new byte[144],0,data,144);Marshal.WriteInt32(data,16,0x2000);
            if(!SetInformationJobObject(h,9,data,144)){CloseHandle(h);throw new IOException();}
            job=h;
        }finally{Marshal.FreeHGlobal(data);}
    }
    public static Process Start(string command,string config,Action<string> error){
        InitJob();
        // Framework creates an auto-flushing StreamWriter before exposing the raw pipe.
        // On UTF-8 consoles its default preamble would precede the JSON bytes.
        if(Console.InputEncoding.GetPreamble().Length!=0){
            try{Console.InputEncoding=new UTF8Encoding(false);}catch(IOException){}
        }
        var info=new ProcessStartInfo(Binary,command+" --disable-color -c stdin"){
            WorkingDirectory=Path.GetDirectoryName(Binary),CreateNoWindow=true,UseShellExecute=false,
            RedirectStandardInput=true,RedirectStandardError=true,RedirectStandardOutput=true
        };
        var p=new Process{StartInfo=info};
        p.ErrorDataReceived+=(s,e)=>{if(e.Data!=null)error(e.Data);};
        p.OutputDataReceived+=(s,e)=>{if(e.Data!=null)error(e.Data);};
        p.Start();
        try{
            if(!AssignProcessToJobObject(job,p.Handle))throw new IOException();
            p.BeginErrorReadLine();p.BeginOutputReadLine();
            byte[] data=Encoding.UTF8.GetBytes(config);
            p.StandardInput.BaseStream.Write(data,0,data.Length);p.StandardInput.BaseStream.Close();
            return p;
        }catch{Stop(p);throw;}
    }
    public static void Stop(Process p){
        if(p==null)return;
        try{if(!p.HasExited){p.Kill();p.WaitForExit(3500);}}catch(InvalidOperationException){}finally{p.Dispose();}
    }
    public static void Validate(string config,Action<string> error){
        var p=Start("check",config,error);
        try{
            if(!p.WaitForExit(8000))throw new TimeoutException();
            p.WaitForExit();if(p.ExitCode!=0)throw new FormatException();
        }finally{Stop(p);}
    }
}
