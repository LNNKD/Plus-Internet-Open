using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using Map = System.Collections.Generic.Dictionary<string,object>;

public class Node {
    public string Name {get;set;}
    public Map Outbound {get;set;}
    public string Type {get {return (string)Outbound["type"];}}
    public string Host {get {return (string)Outbound["server"];}}
    public int Port {get {return (int)Outbound["server_port"];}}
}
public class Feed {
    public string Name {get;set;}
    public string Url {get;set;}
    public List<Node> Nodes {get;set;}
    public DateTime Updated {get;set;}
    public int Skipped {get;set;}
    public string UserAgent {get;set;}
    public bool PreferCore {get;set;}
    public bool SendHwid {get;set;}
    public bool Cleared {get;set;}
    internal Feed WithoutNodes(){
        var copy=(Feed)MemberwiseClone();
        copy.Nodes=new List<Node>();copy.Skipped=0;copy.Cleared=true;
        return copy;
    }
    public string Alias {get;set;}
    public string ProviderTitle {get;set;}
    internal string Title {get{return Alias??ProviderTitle??Name??"Подписка";}}
}
public sealed class SubscriptionError:Exception {
    public SubscriptionError(string message):base(message){}
}
public class Import {
    public const string NeedId="Провайдер требует HWID. Включите его для этой подписки и повторите загрузку.";
    public const string LimitReached="Провайдер сообщил, что лимит устройств исчерпан. Проверьте устройства в личном кабинете провайдера.";
    public const string Refused="Провайдер не принял HWID или не поддерживает этот клиент. Уточните совместимость у провайдера.";
    internal static string CleanTitle(string text){
        string v=Regex.Replace(text??"", @"[\p{Cc}\p{Cf}]"," ").Trim();
        if(v.Length==0||v.Contains("://"))return null;
        return new System.Globalization.StringInfo(v).LengthInTextElements>64?
            new System.Globalization.StringInfo(v).SubstringByTextElements(0,64):v;
    }
    static string ReadTitle(HttpResponseMessage response){
        IEnumerable<string> values;
        if(!response.Headers.TryGetValues("profile-title",out values))return null;
        try{
            var raw=values.First().Trim();
            if(raw.StartsWith("base64:",StringComparison.OrdinalIgnoreCase))raw=B64(raw.Substring(7));
            else raw=Uri.UnescapeDataString(raw);
            return CleanTitle(raw);
        }catch{return null;}
    }
    static bool Flag(HttpResponseMessage r,string name){
        IEnumerable<string> values;
        return r.Headers.TryGetValues(name,out values)&&values.Any(x=>x.Trim().Equals("true",StringComparison.OrdinalIgnoreCase)||x.Trim()=="1");
    }
    internal static bool RemoveNotices(Feed f){
        bool id=false;
        f.Skipped+=f.Nodes.RemoveAll(n=>{
            IPAddress a;
            if(!IPAddress.TryParse(n.Host,out a))return false;
            if(a.IsIPv4MappedToIPv6)a=a.MapToIPv4();
            if(!a.Equals(IPAddress.Any)&&!a.Equals(IPAddress.IPv6Any))return false;
            if((n.Name??"").IndexOf("HWID",StringComparison.OrdinalIgnoreCase)>=0)id=true;
            return true;
        });
        return id;
    }
    public const int Limit=4*1024*1024;
    public static Map M(params object[] pairs){
        var m=new Map(); for(int i=0;i<pairs.Length;i+=2)m[(string)pairs[i]]=pairs[i+1]; return m;
    }
    public static string S(Map m,params string[] keys){
        foreach(var k in keys) if(m!=null && m.ContainsKey(k) && m[k]!=null && !(m[k] is Map) && !(m[k] is List<object>)){
            string v=m[k].ToString(); if(v!="")return v;
        }
        return "";
    }
    static Map Sub(Map m,string k){return m!=null && m.ContainsKey(k) ? m[k] as Map : null;}
    static List<object> Items(Map m,string k){return m!=null && m.ContainsKey(k) ? m[k] as List<object> : null;}
    static string Or(params string[] args){return args.FirstOrDefault(x=>!String.IsNullOrEmpty(x))??"";}
    static bool Yes(string s){return s=="1"||s.Equals("true",StringComparison.OrdinalIgnoreCase);}
    static void Set(Map m,string k,string v){if(v!="")m[k]=v;}
    static string B64(string s){
        s=Regex.Replace(s,@"\s","").Replace('-','+').Replace('_','/');
        return new UTF8Encoding(false,true).GetString(Convert.FromBase64String(s.PadRight((s.Length+3)/4*4,'=')));
    }
    static string Decode(string s){return Uri.UnescapeDataString(s);}
    // Consume a bounded data tree only. No CLR type resolution, aliases or custom constructors.
    static object Value(IParser p,int depth,ref int budget){
        if(depth>32||--budget<0)throw new FormatException();
        Scalar varScalar;SequenceStart varSequence;SequenceEnd endSequence;MappingEnd endMapping;
        if(p.Accept<Scalar>(out varScalar))return p.Consume<Scalar>().Value;
        if(p.TryConsume<SequenceStart>(out varSequence)){
            var a=new List<object>(); while(!p.TryConsume<SequenceEnd>(out endSequence))a.Add(Value(p,depth+1,ref budget)); return a;
        }
        p.Consume<MappingStart>(); var m=new Map();
        while(!p.TryConsume<MappingEnd>(out endMapping)){
            string key=p.Consume<Scalar>().Value;
            m.Add(key,Value(p,depth+1,ref budget));
        }
        return m;
    }
    static object Data(string s){
        var p=new Parser(new StringReader(s)); p.Consume<StreamStart>();p.Consume<DocumentStart>();
        int budget=150000;var v=Value(p,0,ref budget);p.Consume<DocumentEnd>();p.Consume<StreamEnd>();return v;
    }
    static Node Link(string link){
        int i=link.IndexOf("://",StringComparison.Ordinal);
        string kind=link.Substring(0,i).ToLowerInvariant(), rest=link.Substring(i+3);
        var parts=rest.Split(new[]{'#'},2);string label=parts.Length>1?Decode(parts[1]):"";
        rest=parts[0];
        if(kind=="vmess" && !rest.Contains("@")){
            var v=(Map)Data(B64(rest));v["type"]=kind;v["server"]=S(v,"add");v["uuid"]=S(v,"id");v["name"]=S(v,"ps");
            v["network"]=S(v,"net");v["security"]=S(v,"tls");return Build(v);
        }
        var bits=rest.Split(new[]{'?'},2);rest=bits[0].TrimEnd('/');
        var m=new Map();
        if(bits.Length>1)foreach(var entry in bits[1].Split('&')){
            var q=entry.Split(new[]{'='},2); if(q.Length==2)m[Decode(q[0])]=Decode(q[1]);
        }
        if(kind=="ss"&&!rest.Contains("@"))rest=B64(rest);
        int at=rest.LastIndexOf('@'); if(at<1)throw new FormatException();
        string user=Decode(rest.Substring(0,at));
        var u=new Uri("http://"+rest.Substring(at+1));
        m["network"]=Or(S(m,"type"),S(m,"network"),"tcp");if(!rest.Substring(at+1).Contains(":"))throw new FormatException();m["type"]=kind;m["server"]=u.IdnHost;m["port"]=u.Port;m["name"]=label;
        if(kind=="ss"||kind=="tuic"||kind=="socks"||kind=="socks5"){
            if(kind=="ss"&&!user.Contains(":"))user=B64(user);
            var pair=user.Split(new[]{':'},2); m[kind=="ss"?"method":kind=="tuic"?"uuid":"username"]=pair[0];m["password"]=pair[1];
        } else m[kind=="vless"||kind=="vmess"?"uuid":"password"]=user;
        return Build(m);
    }
    static Node Build(Map m){
        string t=S(m,"type").ToLowerInvariant();
        if(t=="ss")t="shadowsocks"; if(t=="hy2")t="hysteria2"; if(t=="socks5")t="socks";
        if(!new[]{"vless","vmess","shadowsocks","trojan","hysteria2","tuic","socks","http"}.Contains(t))throw new FormatException();
        string host=S(m,"server").Trim('[',']'); int port=int.Parse(S(m,"server_port","port"));
        if(Uri.CheckHostName(host)==UriHostNameType.Unknown||port<1||port>65535||S(m,"plugin","detour")!="")throw new FormatException();
        var o=M("type",t,"tag","vpn","server",host,"server_port",port);
        if(t=="vless"||t=="vmess"||t=="tuic")o["uuid"]=Guid.Parse(S(m,"uuid")).ToString();
        if(t=="vless"){
            Set(o,"flow",S(m,"flow")); if(Or(S(m,"encryption"),"none")!="none")throw new FormatException();
        }
        if(t=="vmess"){o["security"]=Or(S(m,"scy","cipher"),S(m,"security")=="tls"?"":S(m,"security"),"auto");o["alter_id"]=int.Parse(Or(S(m,"alter_id","alterId","aid"),"0"));}
        if(t=="shadowsocks"){o["method"]=S(m,"method","cipher");if(S(o,"method")=="")throw new FormatException();}
        if(t=="socks"||t=="http"){Set(o,"username",S(m,"username"));Set(o,"password",S(m,"password"));}
        else if(t!="vless"&&t!="vmess"){o["password"]=S(m,"password","auth");if(S(o,"password")=="")throw new FormatException();}
        if(t=="hysteria2" && S(m,"obfs")!="")o["obfs"]=M("type",S(m,"obfs"),"password",S(m,"obfs-password","obfsParam"));
        if(t=="hysteria2" && Sub(m,"obfs")!=null)o["obfs"]=M("type",S(Sub(m,"obfs"),"type"),"password",S(Sub(m,"obfs"),"password"));
        if(t=="tuic")Set(o,"congestion_control",S(m,"congestion_control","congestion-controller","congestion_control_algo"));
        Map tls=Sub(m,"tls"),reality=Sub(tls,"reality")??Sub(m,"reality-opts");
        string pk=Or(S(m,"pbk"),S(reality,"public_key","public-key")),security=S(m,"security");
        if(t=="trojan"||t=="hysteria2"||t=="tuic"||Yes(S(m,"tls"))||Yes(S(tls,"enabled"))||security=="tls"||security=="reality"||pk!=""){
            var a=M("enabled",true);
            Set(a,"server_name",Or(S(m,"sni","servername","peer"),S(tls,"server_name"),S(m,"host"),host));
            string fp=Or(S(m,"fp","client-fingerprint"),S(Sub(tls,"utls"),"fingerprint"),pk!=""?"chrome":"");
            if(fp!="")a["utls"]=M("enabled",true,"fingerprint",fp);
            if(security=="reality"&&pk=="")throw new FormatException();
            if(pk!="")a["reality"]=M("enabled",true,"public_key",pk,"short_id",Or(S(m,"sid"),S(reality,"short_id","short-id")));
            string alpn=Or(S(m,"alpn"),S(tls,"alpn"));
            var list=Items(m,"alpn")??Items(tls,"alpn");
            if(list!=null)a["alpn"]=list.OfType<string>().ToArray();else if(alpn!="")a["alpn"]=alpn.Split(',');
            // A subscription cannot silently turn off certificate verification.
            o["tls"]=a;
        }
        if(t=="vless"||t=="vmess"||t=="trojan"){
            Map tr=Sub(m,"transport");
            string net=Or(S(tr,"type"),S(m,"network","net"),"tcp");
            if(net=="websocket")net="ws";
            if(net!="tcp"&&net!="raw"&&net!="udp"){
                if(!new[]{"ws","http","grpc","httpupgrade","quic"}.Contains(net))throw new FormatException();
                tr=tr??Sub(m,net+"-opts");
                var a=M("type",net);
                string h=Or(S(m,"host"),S(Sub(tr,"headers"),"Host","host"),S(tr,"host"));
                if(net=="grpc")Set(a,"service_name",Or(S(m,"serviceName","path"),S(tr,"service_name","grpc-service-name")));
                else if(net!="quic"){
                    a["path"]=Or(S(m,"path"),S(tr,"path"),"/");
                    if(net=="ws"&&h!="")a["headers"]=M("Host",h);
                    if(net=="httpupgrade")Set(a,"host",h);if(net=="http"&&h!="")a["host"]=new[]{h};
                }
                o["transport"]=a;
            }
        }
        string name=Regex.Replace(Or(S(m,"name","tag"),host),@"[\p{Cc}\p{Cf}]","").Trim();
        return new Node{Name=name.Substring(0,Math.Min(120,name.Length)),Outbound=o};
    }
    static Map Xray(Map m,string title){
        string t=S(m,"protocol");
        var cfg=Sub(m,"settings");
        var servers=Items(cfg,"vnext")??Items(cfg,"servers");
        var server=servers!=null?servers.FirstOrDefault() as Map:cfg;
        var users=Items(server,"users");
        var u=users!=null?users.FirstOrDefault() as Map:server;
        var st=Sub(m,"streamSettings");
        var tls=Sub(st,"realitySettings")??Sub(st,"tlsSettings");
        var net=Or(S(st,"network"),"tcp");
        var opts=Sub(st,net+"Settings");
        if(Sub(st,"sockopt")!=null&&S(Sub(st,"sockopt"),"dialerProxy")!="")throw new FormatException();
        var result=M("type",t,"name",Or(title,S(m,"tag")),"server",S(server,"address"),"port",S(server,"port"),
            "uuid",S(u,"id"),"password",S(u,"password","pass"),"username",S(u,"user"),"method",S(u,"method"),
            "flow",S(u,"flow"),"scy",S(u,"security"),"alterId",S(u,"alterId"),"encryption",S(u,"encryption"),
            "network",net,"security",S(st,"security"),"sni",S(tls,"serverName"),"fp",S(tls,"fingerprint"),
            "pbk",S(tls,"publicKey","password"),"sid",S(tls,"shortId"),"alpn",Items(tls,"alpn"),
            "path",S(opts,"path"),"host",Or(S(opts,"host"),S(Sub(opts,"headers"),"Host","host")),"serviceName",S(opts,"serviceName"));
        return result;
    }
    static void FromData(object data,Feed f,string title=""){
        var m=data as Map;var list=data as List<object>??Items(m,"proxies")??Items(m,"outbounds");
        if(list!=null){foreach(var v in list)FromData(v,f,Or(S(m,"remarks"),title));return;}
        if(m==null||new[]{"selector","urltest","direct","block","dns"}.Contains(S(m,"type")))return;
        if(new[]{"freedom","blackhole","dns"}.Contains(S(m,"protocol")))return;
        try{f.Nodes.Add(Build(S(m,"protocol")==""?m:Xray(m,title)));}catch(Exception){f.Skipped++;}
    }
    public static Feed Parse(string raw){
        if(raw.Length>Limit)throw new FormatException();
        string s=raw.Trim().TrimStart('\uFEFF').Trim();
        if(!s.Contains("://")&&!s.Contains(":")&&!s.StartsWith("["))s=B64(s).Trim().TrimStart('\uFEFF');
        Feed f=new Feed{Nodes=new List<Node>(),Updated=DateTime.Now};
        if(s.StartsWith("{")||s.StartsWith("[")||Regex.IsMatch(s,@"(?m)^\s*proxies\s*:"))FromData(Data(s),f);
        else foreach(string line in s.Split('\n')){
            var l=line.Trim(); if(l==""||l.StartsWith("#"))continue;
            try{f.Nodes.Add(Link(l));}catch(Exception){f.Skipped++;}
        }
        int received=f.Nodes.Count;
        bool needs=RemoveNotices(f);
        if(received>0&&f.Nodes.Count==0)throw new SubscriptionError(needs?NeedId:"Вместо серверов провайдер вернул служебные сообщения. Проверьте доступ к подписке.");
        if(f.Nodes.Count==0||f.Nodes.Count>3000)throw new FormatException();
        f.Name=f.Nodes.Count==1?f.Nodes[0].Name:"Локальный список";return f;
    }
    public static async Task<Feed> Load(string value,Settings settings,bool sendHwid,HttpMessageHandler transport=null,string agent=null,bool preferCore=false){
        string s=value.Trim();
        if(s.Contains("\n")||!s.StartsWith("https://",StringComparison.OrdinalIgnoreCase))return await Task.Run(()=>Parse(s));
        var original=new Uri(s);var url=original;
        if(original.Scheme!="https"||original.UserInfo!="")throw new FormatException();
        using(var client=new HttpClient(transport??new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate}))
        using(var cts=new CancellationTokenSource(TimeSpan.FromSeconds(25))){
            string standard="PlusInternetOpen/"+Updates.Label+" (Windows; x64)";
            string core="sing-box/1.14.8";
            if(String.IsNullOrWhiteSpace(agent))agent=null;
            else{
                if(agent.Length>192||agent.Any(ch=>ch<' '||ch>'~')||!client.DefaultRequestHeaders.UserAgent.TryParseAdd(agent))
                    throw new SubscriptionError("Проверьте User-Agent. Допустима одна строка до 192 символов ASCII.");
                client.DefaultRequestHeaders.UserAgent.Clear();
            }
            bool retried=false;
            string hwid=sendHwid?settings.DeviceId(original):null;
            for(int i=0;i<5;i++){
                if(url.Scheme!="https"||url.UserInfo!="")throw new FormatException();
                using(var request=new HttpRequestMessage(HttpMethod.Get,url)){
                bool sameOrigin=original.IdnHost==url.IdnHost&&original.Port==url.Port;
                request.Headers.UserAgent.ParseAdd(agent!=null?(sameOrigin?agent:standard):(preferCore?core:standard));
                if(sendHwid){
                    if(!sameOrigin)
                        throw new SubscriptionError("Ссылка перенаправляет на другой домен или порт. HWID туда не отправлен. Используйте прямую ссылку провайдера.");
                    request.Headers.Add("x-hwid",hwid);
                    request.Headers.Add("x-device-os","Windows");
                    request.Headers.Add("x-device-model","Windows PC");
                }
                using(var r=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,cts.Token)){
                    if(Flag(r,"x-hwid-max-devices-reached")||Flag(r,"x-hwid-limit"))throw new SubscriptionError(LimitReached);
                    if(Flag(r,"x-hwid-not-supported"))throw new SubscriptionError(sendHwid?Refused:NeedId);
                    if((int)r.StatusCode>=300&&(int)r.StatusCode<400&&r.Headers.Location!=null){url=new Uri(url,r.Headers.Location);continue;}
                    if(r.StatusCode==HttpStatusCode.NotFound){
                        if(agent==null&&!retried&&i<4){
                            retried=true;preferCore=!preferCore;url=original;continue;
                        }
                        throw new SubscriptionError("HTTP 404. Проверьте ссылку и срок подписки. Если провайдер указал User-Agent, введите его в параметрах подписки.");
                    }
                    r.EnsureSuccessStatusCode();
                    using(var stream=await r.Content.ReadAsStreamAsync())
                    using(var buf=new MemoryStream()){
                        byte[] bytes=new byte[16384];int n;
                        while((n=await stream.ReadAsync(bytes,0,bytes.Length,cts.Token))>0){
                            if(buf.Length+n>Limit)throw new FormatException();buf.Write(bytes,0,n);
                        }
                        Feed f;
                        try{f=await Task.Run(()=>Parse(Encoding.UTF8.GetString(buf.ToArray())));}
                        catch(SubscriptionError err){if(sendHwid&&err.Message==NeedId)throw new SubscriptionError(Refused);throw;}
                        f.Name=original.IdnHost;f.ProviderTitle=ReadTitle(r);f.Url=s;f.SendHwid=sendHwid;
                        f.UserAgent=agent;f.PreferCore=agent==null&&preferCore;return f;
                    }
                }
                }
            }
        }
        throw new HttpRequestException();
    }
}
