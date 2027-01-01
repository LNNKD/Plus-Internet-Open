using System;
using System.IO;
using System.Text;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using System.Net.Sockets;
using System.Threading;
using System.Linq;
using Map=System.Collections.Generic.Dictionary<string,object>;

using System.Windows.Forms;
class Tests {
    static void Assert(bool ok){if(!ok)throw new Exception("Test failed");}
    static string B64(string s){return Convert.ToBase64String(Encoding.UTF8.GetBytes(s));}
    [STAThread] public static void Main(string[] args){
        if(!args.Contains("--ui"))Console.InputEncoding=new UTF8Encoding(true);
        if(args.Contains("--live")){
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            var last=Updates.Latest(new Version(1,1,4,0));
            Assert(last!=null&&last.Version==Updates.Current);
            Updates.Verify(Path.GetFullPath("build/PlusInternet.exe"),last);
            var file=Updates.Download(last,Path.GetFullPath("build"));
            try{Assert(Updates.Run(file,"--probe"));Console.WriteLine("Downloaded GitHub release v"+last.Label+" verified and started");}
            finally{Updates.Discard(file);}
            return;
        }
        CheckUpdater();
        Engine.CheckFiles();
        Assert(Settings.Resource("index.html").Contains("importDialog"));
        var c=Settings.Fresh();
        const string id="12345678-1234-4234-8234-123456789abc";
        string a="vless://"+id+"@example.com:443?security=tls&type=ws&host=edge.example.com&path=%2Fws#Test";
        string b="trojan://abc@example.com:443?security=tls&type=grpc&serviceName=test";
        CheckHwid(a);
        CheckClear(a);
        CheckAgents(a);
        CheckMusic(Import.Parse(a).Nodes.Single());
        var links=new[]{a,b,
            "[{\"remarks\":\"Example\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\""+id+"\"}]}]},\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"path\":\"/ws\"}}}]}]","ss://"+B64("aes-128-gcm:abc")+"@example.com:443","hy2://pass@example.com:443","tuic://"+id+":pass@example.com:443",
            "vmess://"+B64("{\"ps\":\"test\",\"add\":\"example.com\",\"port\":\"443\",\"id\":\""+id+"\",\"net\":\"ws\",\"tls\":\"tls\"}"),
            "proxies:\n  - {name: Test, server: example.com, port: 443, type: trojan, password: test, tls: true}",
            "{\"outbounds\":[{\"type\":\"socks\",\"server\":\"example.com\",\"server_port\":1080}],\"inbounds\":[{\"type\":\"mixed\",\"listen\":\"0.0.0.0\"}]}",
            "vless://"+id+"@example.com:443?type=tcp&security=reality&flow=xtls-rprx-vision&pbk=ZXhhbXBsZV9rZXlfZm9yX3Rlc3RzX29ubHlfMTIzNDU&fp=chrome&sni=example.com&sid=1234"};
        var feed=Import.Parse(B64(a+"\n"+b+"\ninvalid"));Assert(feed.Nodes.Count==2&&feed.Skipped==1);
        c.Feeds.Add(feed);
        Settings.TestPath=Path.GetFullPath("build/test.dat");
        try{
            c.Save();c.Save();
            Assert(!Encoding.UTF8.GetString(File.ReadAllBytes(Settings.TestPath)).Contains(id));
            c=Settings.Load();
        }finally{if(File.Exists(Settings.TestPath))File.Delete(Settings.TestPath);}
        Assert(c.Feeds[0].Nodes[0].Port==443 && c.Rules.Length==14);
        c.CustomDirect="test.ru, private.example\n192.168.3.2/32";c.CustomVpn="тест.рф\nTest.exe";
        foreach(string s in links){
            var n=Import.Parse(s).Nodes.Single();
            foreach(bool tun in new[]{true,false}){
                c.Tun=tun;c.Split=tun;
                string json=Engine.Config(c,n);
                Assert(!json.Contains("0.0.0.0")&&!json.Contains("license_key"));
                Engine.Validate(json,Console.WriteLine);
            }
            Console.WriteLine(n.Type+" OK");
        }
        c.Tun=false;c.Split=true;
        var probe=new TcpListener(IPAddress.Loopback,0);probe.Start();c.Port=((IPEndPoint)probe.LocalEndpoint).Port;probe.Stop();
        using(var traffic=new Traffic(c.Port)){
        var p=Engine.Start("run",Engine.Config(c,feed.Nodes[0],traffic.Options()),Console.WriteLine);
        try{
            using(var client=new TcpClient()){
                for(int i=0;i<50;i++){
                    try{client.Connect(IPAddress.Loopback,c.Port);break;}catch(SocketException){Thread.Sleep(60);}
                }
                client.ReceiveTimeout=3000;
                var stream=client.GetStream();stream.Write(new byte[]{5,1,0},0,3);
                Assert(stream.ReadByte()==5 && stream.ReadByte()==0);
            }
            Console.WriteLine("Loopback SOCKS5 OK");
            CheckTraffic(c.Port,traffic);
        }finally{Engine.Stop(p);}
        }
        Assert(Latency.Median(new long[]{174,198,485})==198);
        Engine.Validate(Latency.Config(feed.Nodes[0],c.Port,"test"),Console.WriteLine);
        if(args.Contains("--ui"))Ui(a.Replace("#Test","#%F0%9F%87%AB%F0%9F%87%AE%20Finland%20%C2%B7%20Demo"),c.Port);
    }
    static void CheckTraffic(int proxyPort,Traffic meter){
        var ready=new ManualResetEventSlim();var seen=new ManualResetEventSlim();
        var watching=meter.Watch(r=>{if(r!=null){ready.Set();if(r[0]>0.05&&r[0]>5*r[1])seen.Set();}});
        Assert(ready.Wait(9000));
        var target=new TcpListener(IPAddress.Loopback,0);target.Start();
        try{
            int port=((IPEndPoint)target.LocalEndpoint).Port;
            using(var tcp=new TcpClient("127.0.0.1",proxyPort)){
                tcp.ReceiveTimeout=4000;
                var stream=tcp.GetStream();
                byte[] request=Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:"+port+" HTTP/1.1\r\nHost: 127.0.0.1:"+port+"\r\n\r\n");
                stream.Write(request,0,request.Length);
                Latency.RequireStatus(stream,200);
                stream.WriteByte(7);
                var a=target.AcceptTcpClientAsync();Assert(a.Wait(4000));
                using(var accepted=a.Result){
                    accepted.ReceiveTimeout=4000;
                    var server=accepted.GetStream();Assert(server.ReadByte()==7);
                    byte[] data=new byte[128*1024];server.Write(data,0,data.Length);
                    int left=data.Length;
                    while(left>0){int read=stream.Read(data,0,left);Assert(read>0);left-=read;}
                }
            }
            Assert(seen.Wait(5500));
            Console.WriteLine("Asymmetric transfer 128 KiB download, separate speed counters OK");
        }finally{target.Stop();meter.Dispose();watching.Wait(3000);}
    }
    class Provider:HttpMessageHandler {
        public Func<HttpRequestMessage,HttpResponseMessage> Respond;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req,CancellationToken cancel){
            return Task.FromResult(Respond(req));
        }
    }
    static void CheckMusic(Node node){
        foreach(var split in new[]{true,false})foreach(var tun in new[]{true,false}){
            var s=Settings.Fresh();s.Split=split;s.Tun=tun;s.RussianVpn=true;s.CustomVpn="yandex.net";
            Assert(!Engine.Config(s,node,null,false).Contains("predefined")&&!Engine.Config(s,node).Contains("cloudcdn-"));
            s.Routing.profiles[0].musicDirect=true;
            var json=Engine.Config(s,node,null,true);
            Assert(!json.Contains("predefined"));
            Engine.Validate(json,Console.WriteLine);
            var v4=Engine.Config(s,node,null,false);
            Assert(v4.Contains("predefined")==tun);
            if(tun){
                Assert(v4.IndexOf("AAAA",StringComparison.Ordinal)<v4.IndexOf("music.yandex.net",StringComparison.Ordinal));
                Engine.Validate(v4,Console.WriteLine);
                if(split)CheckMusicDns(v4);
            }
            foreach(string section in new[]{"route","dns"}){
                var root=(Map)Settings.Json().DeserializeObject(json);
                var rules=(object[])((Map)root[section])["rules"];
                string target=section=="dns"?"server":"outbound";
                var relevant=rules.Cast<Map>()
                    .Where(r=>r.ContainsKey("domain_suffix")||r.ContainsKey("domain_regex")).ToArray();
                var domains=(object[])relevant[0]["domain_suffix"];
                Assert(domains.Contains("music.yandex.net")&&domains.Contains("strm.yandex.net"));
                Assert((string)relevant[0][target]==(section=="dns"?"local":"direct"));
                Assert(relevant[1].ContainsKey("domain_regex")&&relevant[1][target].Equals(relevant[0][target]));
                Assert((string)relevant[2][target]==(section=="dns"?"remote":"vpn"));
            }
            Assert(json.Contains("Яндекс Музыка.exe")==tun);
        }
        Console.WriteLine("Music routing and DNS precedence OK");
    }
    static void CheckMusicDns(string config){
        // Exercise the real first DNS rule without bringing up a second TUN or contacting a resolver.
        var root=(Map)Settings.Json().DeserializeObject(config);
        var dns=(Map)root["dns"];
        var filter=((object[])dns["rules"])[0];
        dns["rules"]=new object[]{filter,
            Import.M("query_type",new[]{"A"},"action","predefined","answer",new[]{"api.music.yandex.net. 30 IN A 192.0.2.1"}),
            Import.M("action","predefined","answer",new[]{"test.example. 30 IN AAAA 2001:db8::1"})};
        int port;
        using(var free=new UdpClient(new IPEndPoint(IPAddress.Loopback,0)))port=((IPEndPoint)free.Client.LocalEndPoint).Port;
        root["inbounds"]=new[]{Import.M("type","direct","listen","127.0.0.1","listen_port",port,"network","udp")};
        ((Map)root["route"])["rules"]=new[]{Import.M("network","udp","action","hijack-dns")};
        var process=Engine.Start("run",Settings.Json().Serialize(root),Console.WriteLine);
        try{
            using(var socket=new UdpClient()){
                socket.Connect(IPAddress.Loopback,port);socket.Client.ReceiveTimeout=350;
                byte[] types={28,65,64,1,28};
                for(int query=0;query<types.Length;query++){
                    byte type=types[query];
                    bool control=query==types.Length-1;
                    string name=control?"test.example":"api.music.yandex.net";
                    byte[] data=new byte[]{0x12,type,1,0,0,1,0,0,0,0,0,0}
                        .Concat(name.Split('.').SelectMany(label=>new[]{(byte)label.Length}.Concat(Encoding.ASCII.GetBytes(label))))
                        .Concat(new byte[]{0,0,type,0,1}).ToArray();
                    byte[] answer=null;
                    for(int i=0;i<10&&answer==null;i++){
                        if(process.HasExited)throw new IOException();
                        socket.Send(data,data.Length);
                        var peer=new IPEndPoint(IPAddress.Loopback,port);
                        try{answer=socket.Receive(ref peer);}catch(SocketException){Thread.Sleep(60);}
                    }
                    Assert(answer!=null&&answer.Length>=12&&answer[1]==type&&(answer[3]&15)==0);
                    Assert(answer[7]==(control||type==1?1:0));
                }
            }
        }finally{Engine.Stop(process);}
        Console.WriteLine("Loopback DNS: Music A preserved, AAAA/HTTPS/SVCB empty, unrelated AAAA preserved");
    }
    static void CheckClear(string link){
        var s=Settings.Fresh();var source=Import.Parse(link);source.Url="https://sub.example.com/a";
        source.SendHwid=true;source.UserAgent="Example/2";source.Alias="Work";
        s.Feeds.Add(Import.Parse(link));s.Feeds.Add(source);s.FeedIndex=1;
        s.Routing.profiles[0].musicDirect=true;s.DeviceSeed="test";
        Settings.TestPath=Path.GetFullPath("build/clear-"+Guid.NewGuid().ToString("N")+".dat");
        try{
            s.Save();string file=Settings.TestPath;
            try{
                Settings.TestPath=Path.Combine(file,"blocked.dat");
                try{s.ClearServers(true);throw new Exception("Unexpected save");}catch(IOException){}
                Assert(s.Feeds.Count==2&&s.FeedIndex==1&&s.Feeds[1].Nodes.Count==1);
            }finally{Settings.TestPath=file;}
            s.ClearServers(false);s=Settings.Load();
            var kept=s.Feeds.Single();
            Assert(kept.Nodes.Count==0&&kept.Cleared&&kept.Url==source.Url&&kept.SendHwid&&kept.Alias=="Work"&&kept.UserAgent=="Example/2");
            Assert(s.FeedIndex==0&&s.ServerIndex==0&&s.Routing.profiles[0].musicDirect&&s.DeviceSeed=="test");
            s.Feeds.Add(Import.Parse(link));s.ClearServers(true);
            Assert(Settings.Load().Feeds.Count==0&&Settings.Load().Rules.Length==14);
        }finally{if(File.Exists(Settings.TestPath))File.Delete(Settings.TestPath);}
        Console.WriteLine("Clear all: save failure, retained subscriptions and full removal OK");
    }
    static void CheckAgents(string link){
        var settings=Settings.Fresh();const string url="https://sub.example.com/a";int count=0;
        var provider=new Provider{Respond=req=>{
            count++;Assert(!req.Headers.Contains("x-hwid"));
            if(req.Headers.UserAgent.ToString().StartsWith("PlusInternetOpen/"))return new HttpResponseMessage(HttpStatusCode.NotFound);
            Assert(req.Headers.UserAgent.ToString()=="sing-box/1.14.8");
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(link)};
        }};
        var f=Import.Load(url,settings,false,provider).GetAwaiter().GetResult();
        Assert(f.PreferCore&&count==2&&f.Nodes.Count==1);
        Import.Load(url,settings,false,provider,null,f.PreferCore).GetAwaiter().GetResult();
        Assert(count==3);
        foreach(var code in new[]{401,403,404,429}){
            count=0;provider.Respond=req=>{count++;return new HttpResponseMessage((HttpStatusCode)code);};
            try{Import.Load(url,settings,false,provider).GetAwaiter().GetResult();throw new Exception("HTTP error ignored");}
            catch(SubscriptionError e){Assert(code==404&&e.Message.Contains("404"));}
            catch(HttpRequestException){Assert(code!=404);}
            Assert(count==(code==404?2:1));
        }
        count=0;
        try{Import.Load(url,settings,false,provider,"Bad\r\nX-Header: value").GetAwaiter().GetResult();throw new Exception("Invalid UA");}
        catch(SubscriptionError){Assert(count==0);}
        provider.Respond=req=>{
            count++;
            if(count==1){
                Assert(req.Headers.UserAgent.ToString()=="Example/2");
                var move=new HttpResponseMessage(HttpStatusCode.Redirect);move.Headers.Location=new Uri("https://cdn.example.com/b");return move;
            }
            Assert(req.Headers.UserAgent.ToString().StartsWith("PlusInternetOpen/"));
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(link)};
        };
        Assert(Import.Load(url,settings,false,provider,"Example/2").GetAwaiter().GetResult().UserAgent=="Example/2"&&count==2);
        Console.WriteLine("Subscription User-Agent fallback OK");
    }
    static void CheckHwid(string link){
        var settings=Settings.Fresh();
        const string url="https://sub.example.com/a";
        Settings.TestPath=Path.GetFullPath("build/device-test.dat");
        try{
            var fake=link.Replace("example.com:443","0.0.0.0:1").Replace("#Test","#HWID");
            try{Import.Parse(B64(fake+"\n"+fake));throw new Exception("Placeholder accepted");}
            catch(SubscriptionError e){Assert(e.Message==Import.NeedId);}
            var handler=new Provider{Respond=req=>{
                Assert(!req.Headers.Contains("x-hwid"));
                return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(B64(fake+"\n"+link))};
            }};
            var first=Import.Load(url,settings,false,handler).GetAwaiter().GetResult();
            Assert(!first.SendHwid&&first.Nodes.Count==1&&first.Skipped==1&&settings.DeviceSeed==null);
            first.Nodes[0].Outbound["server"]="0.0.0.0";first.Nodes[0].Name="HWID";
            settings.Feeds.Add(first);settings.Save();settings=Settings.Load();
            Assert(settings.Feeds[0].Url==url&&settings.Feeds[0].Nodes.Count==0);
            string id=null;
            handler=new Provider{Respond=req=>{
                id=req.Headers.GetValues("x-hwid").Single();
                Assert(System.Text.RegularExpressions.Regex.IsMatch(id,"^[a-zA-Z0-9=-]{10,64}$"));
                Assert(req.Headers.GetValues("x-device-os").Single()=="Windows");
                Assert(req.Headers.UserAgent.ToString().Contains("PlusInternetOpen/"));
                return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(link)};
            }};
            var accepted=Import.Load(url,settings,true,handler).GetAwaiter().GetResult();
            settings.Feeds[0]=accepted;settings.Save();settings=Settings.Load();
            Assert(settings.Feeds.Single().SendHwid&&settings.DeviceId(new Uri(url))==id);
            Assert(settings.DeviceId(new Uri("https://sub.example.com/new"))==id);
            Assert(settings.DeviceId(new Uri("https://other.example.com"))!=id);
            foreach(string header in new[]{"x-hwid-not-supported","x-hwid-limit","x-hwid-max-devices-reached"}){
                handler=new Provider{Respond=req=>{
                    var r=new HttpResponseMessage(HttpStatusCode.Forbidden);r.Headers.Add(header,"true");return r;
                }};
                try{Import.Load(url,settings,true,handler).GetAwaiter().GetResult();throw new Exception("Provider error ignored");}
                catch(SubscriptionError e){Assert(e.Message==(header=="x-hwid-not-supported"?Import.Refused:Import.LimitReached));}
            }
            int requests=0;
            handler=new Provider{Respond=req=>{
                requests++;
                var r=new HttpResponseMessage(HttpStatusCode.Redirect);r.Headers.Location=new Uri("https://other.example.com/");return r;
            }};
            try{Import.Load(url,settings,true,handler).GetAwaiter().GetResult();throw new Exception("Cross-origin redirect accepted");}
            catch(SubscriptionError){Assert(requests==1);}
            Console.WriteLine("HWID consent, persistence, provider isolation, redirects, limits and placeholder migration OK");
        }finally{if(File.Exists(Settings.TestPath))File.Delete(Settings.TestPath);}
    }
    static void CheckUpdater(){
        string meta=Settings.Json().Serialize(new{tag_name="v1.10.0",draft=false,prerelease=false,
            assets=new[]{new{name="PlusInternet.exe",id=123L,size=50000000,digest="sha256:"+new string('a',64)}}});
        var newer=Updates.Parse(meta,new Version(1,9,0,0));Assert(newer.Label=="1.10.0");
        Assert(Updates.Parse(meta,newer.Version)==null);
        Assert(Updates.Parse(meta,new Version(2,0,0,0))==null);
        foreach(var bad in new[]{meta.Replace("false","true"),meta.Replace("sha256","none"),meta.Replace(".exe",".zip"),meta.Replace("1.10.0","1.10.0-rc")}){
            try{Updates.Parse(bad,new Version(1,9,0,0));throw new Exception("Invalid release accepted");}catch(InvalidDataException){}
        }
        string dir=Path.Combine("build",Guid.NewGuid().ToString("N"));Directory.CreateDirectory(dir);
        string current=Path.Combine(dir,"current.exe"),next=Path.Combine(dir,"next.exe");
        File.WriteAllText(current,"old");File.WriteAllText(next,"new");
        newer.Size=3;
        try{Updates.Verify(next,newer);throw new Exception("Invalid digest accepted");}catch(InvalidDataException){}
        try{Updates.Swap(current,next,()=>false);throw new Exception("Should roll back");}catch(IOException){}
        Assert(File.ReadAllText(current)=="old");
        File.WriteAllText(next,"new");Updates.Swap(current,next,()=>true);
        Assert(File.ReadAllText(current)=="new"&&!File.Exists(next+".previous"));
        File.Delete(current);Directory.Delete(dir);
        Console.WriteLine("Versions, digest rejection, replacement and rollback OK");
    }
    static void Ui(string link,int port){
        Application.EnableVisualStyles();
        var settings=Settings.Fresh();settings.Port=port;
        var app=new App(settings,false,true);
        app.TestProbe=n=>new Latency.Result{samples=new long[]{50,52,54},median=52};
        app.TestProvider=()=>new Provider{Respond=req=>{
            if(!req.Headers.Contains("x-hwid")){
                var error=new HttpResponseMessage(HttpStatusCode.Forbidden);error.Headers.Add("x-hwid-not-supported","true");return error;
            }
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(link)};
        }};
        app.StartPosition=FormStartPosition.Manual;app.Left=-1400;app.ShowInTaskbar=false;
        app.Shown+=async(s,e)=>{
            try{
                for(int i=0;i<100;i++){
                    await System.Threading.Tasks.Task.Delay(160);
                    if(app.view.CoreWebView2!=null&&await app.view.ExecuteScriptAsync("document.getElementById('importDialog')?.open")=="true")break;
                }
                var web=app.view.CoreWebView2;
                Console.WriteLine(await web.ExecuteScriptAsync("document.title+' '+document.querySelector('dialog[open]')?.id+' '+Array.from(document.fonts).map(f=>f.family+' '+f.status)"));
                Assert(await web.ExecuteScriptAsync("document.querySelector('dialog[open]')?.id==='importDialog'")=="true");
                for(int i=0;i<5;i++){
                    if(i==1)await web.ExecuteScriptAsync("document.querySelector('#key').value="+Settings.Json().Serialize(link)+";document.querySelector('#importBtn').click()");
                    if(i>1)await web.ExecuteScriptAsync("showPage('"+new[]{"","","home","settings","about"}[i]+"')");
                    await System.Threading.Tasks.Task.Delay(800);
                    using(var file=File.Create("build/ui"+i+".png"))await web.CapturePreviewAsync(Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat.Png,file);
                    if(i==1)Assert(await web.ExecuteScriptAsync("state.profiles.length===1 && !document.getElementById('importDialog').open")=="true");
                }
                await web.ExecuteScriptAsync("showPage('settings');document.querySelector('[data-route-mode=full]').click();document.querySelector('#applyRoutes').click()");
                await System.Threading.Tasks.Task.Delay(600);
                Assert(await web.ExecuteScriptAsync("state.rules.enabled===false")=="true");
                Assert(Settings.Load().Feeds.Single().Nodes.Single().Port==443);
                await web.ExecuteScriptAsync("send('transport',{mode:'proxy'})");
                await System.Threading.Tasks.Task.Delay(350);
                Assert(await web.ExecuteScriptAsync("state.mode==='proxy'")=="true");
                await web.ExecuteScriptAsync("send('connect')");
                for(int i=0;i<60;i++){
                    await System.Threading.Tasks.Task.Delay(100);
                    if(await web.ExecuteScriptAsync("state.phase==='online'")=="true")break;
                }
                Assert(await web.ExecuteScriptAsync("state.phase==='online'")=="true");
                Assert(await web.ExecuteScriptAsync("!$('test').disabled&&$('clearServers').disabled")=="true");
                await web.ExecuteScriptAsync("$('test').click()");
                await Task.Delay(2650);
                Console.WriteLine("Timer and diagnostic: "+await web.ExecuteScriptAsync("[$('elapsed').textContent,$('diag').textContent,state.rate]"));
                Assert(await web.ExecuteScriptAsync("$('elapsed').textContent!=='00:00:00'&&$('elapsed').textContent!=='—'&&$('diag').textContent.includes('52')&&state.rate?.length===2")=="true");
                await web.ExecuteScriptAsync("send('disconnect')");
                await System.Threading.Tasks.Task.Delay(500);
                Assert(await web.ExecuteScriptAsync("state.phase==='idle'&&$('elapsed').textContent==='—'")=="true");
                await web.ExecuteScriptAsync("document.querySelector('[data-route-mode=split]').click();routeProfile().entries=[];renderRouting();$('musicToggle').click();$('routingPreset').click()");
                await Task.Delay(500);
                Assert(Settings.Load().Rules.Length==14&&Settings.Load().Split&&Settings.Load().Routing.profiles[0].musicDirect);
                await web.ExecuteScriptAsync("$('routingPreset').click()");
                Assert(await web.ExecuteScriptAsync("!changed()&&routeProfile().entries.length===14&&!document.querySelector('dialog[open]')")=="true");
                Assert(await web.ExecuteScriptAsync("state.update.enabled===true")=="true");
                await web.ExecuteScriptAsync("$('autoupdate').click()");
                await System.Threading.Tasks.Task.Delay(250);
                Assert(!Settings.Load().AutoUpdate);
                await web.ExecuteScriptAsync("$('autoupdate').click();showPage('home')");
                await System.Threading.Tasks.Task.Delay(400);
                Assert(Settings.Load().AutoUpdate);
                await web.ExecuteScriptAsync("state.update.ready=true;state.update.version='1.2.0';renderRelease();offerUpdate()");
                await System.Threading.Tasks.Task.Delay(350);
                Assert(await web.ExecuteScriptAsync("$('updateDialog').open")=="true");
                using(var file=File.Create("build/dialog.png"))await web.CapturePreviewAsync(Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat.Png,file);
                await web.ExecuteScriptAsync("$('postpone').click()");
                await System.Threading.Tasks.Task.Delay(1250);
                Assert(await web.ExecuteScriptAsync("!$('updateDialog').open")=="true");
                await web.ExecuteScriptAsync("state.update.ready=false;openImport();$('key').value='https://sub.example.com/example';syncConsent();$('importBtn').click()");
                await Task.Delay(450);
                Assert(await web.ExecuteScriptAsync("$('formError').textContent.includes('HWID')&&!$('hwidChoice').hidden&&!$('hwidConsent').checked")=="true");
                await web.ExecuteScriptAsync("$('hwidConsent').click();$('importBtn').click()");
                await Task.Delay(800);
                Assert(await web.ExecuteScriptAsync("state.profiles.length===2&&state.sources[0].enabled")=="true");
                await web.ExecuteScriptAsync("$('deviceOpen').click()");
                await Task.Delay(400);
                using(var file=File.Create("build/hwid.png"))await web.CapturePreviewAsync(Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat.Png,file);
                await web.ExecuteScriptAsync("$('deviceOff').click()");
                await Task.Delay(300);
                Assert(!Settings.Load().Feeds.Last().SendHwid);
                await web.ExecuteScriptAsync("$('deviceOpen').click();$('deviceConsent').click();$('deviceAgent').value='Example/2';$('deviceApply').click()");
                await Task.Delay(600);
                Assert(Settings.Load().Feeds.Last().SendHwid&&Settings.Load().Feeds.Last().UserAgent=="Example/2");
                Assert(await web.ExecuteScriptAsync("state.profiles.length===2&&!$('deviceDialog').open")=="true");
                await web.ExecuteScriptAsync("showPage('servers');state.groups[0].title='Nord · личная';state.groups[1].title='Travel';state.profiles[1].name='Япония';state.profiles.push({...state.profiles[0],name:'Латвия',id:'0-1'},{...state.profiles[1],name:'Нидерланды',id:'1-1'});state.pings={'0-0':{samples:[181,198,224],median:198},'0-1':{samples:[],error:'TLS'},'1-0':{samples:[219,254,338],median:254}};renderList()");
                await Task.Delay(550);
                Assert(await web.ExecuteScriptAsync("document.querySelectorAll('#list > .source-head').length===2&&!$('noConnection').open&&$('noConnection').querySelectorAll('.server-row').length===1&&$('notTested').querySelectorAll('.server-row').length===1&&$('list').lastElementChild.id==='noConnection'")=="true");
                using(var file=File.Create("build/groups.png"))await web.CapturePreviewAsync(Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat.Png,file);
                await web.ExecuteScriptAsync("$('workingOnly').click()");
                Assert(await web.ExecuteScriptAsync("document.querySelectorAll('#list .server-row').length===4&&!$('noConnection')")=="true");
                Assert(await web.ExecuteScriptAsync("$('workingOnly').getAttribute('aria-checked')==='false'")=="true");
                await web.ExecuteScriptAsync("send('traySetting',{enabled:state.tray})");
                await Task.Delay(350);
                await web.ExecuteScriptAsync("$('findServer').value='missing';renderList();$('clearServers').click()");
                Assert(await web.ExecuteScriptAsync("$('clearDialog').open&&$('clearCount').textContent.includes('2')&&$('forgetSubscriptions').getAttribute('aria-checked')==='false'")=="true");
                using(var file=File.Create("build/clear.png"))await web.CapturePreviewAsync(Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat.Png,file);
                await web.ExecuteScriptAsync("$('clearDialog').querySelector('[data-close]').click()");
                Assert(Settings.Load().Feeds.Count==2);
                await web.ExecuteScriptAsync("$('clearServers').click();$('clearConfirm').click()");
                await Task.Delay(400);
                Assert(await web.ExecuteScriptAsync("!$('clearDialog').open&&state.profiles.length===0&&state.sources.length===1&&$('findServer').value===''&&$('clearServers').disabled&&$('activeName').textContent==='Не выбран'")=="true");
                Assert(Settings.Load().Feeds.Single().Cleared);
                await web.ExecuteScriptAsync("$('refreshSubscriptions').click()");
                await Task.Delay(600);
                Assert(await web.ExecuteScriptAsync("state.profiles.length===1&&!state.sources[0].cleared")=="true");
                await web.ExecuteScriptAsync("$('clearServers').click();$('forgetSubscriptions').click();$('clearConfirm').click()");
                await Task.Delay(400);
                Assert(Settings.Load().Feeds.Count==0&&Settings.Load().Routing.profiles[0].musicDirect);
                Assert(await web.ExecuteScriptAsync("!state.hasSubscription&&!state.profiles.length&&$('deviceBar').hidden")=="true");
                Console.WriteLine("WebView2 clear, cancel, restore and working switch OK");
                Console.WriteLine("WebView2 diagnostics, timer, instant presets, grouping, working filter, import and HWID OK");
                app.Close();
            }catch(Exception err){Console.WriteLine(err);Environment.Exit(1);}
        };
        Application.Run(app);
    }
}


