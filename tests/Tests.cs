using System;
using System.IO;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Linq;

using System.Windows.Forms;
class Tests {
    static void Assert(bool ok){if(!ok)throw new Exception("Test failed");}
    static string B64(string s){return Convert.ToBase64String(Encoding.UTF8.GetBytes(s));}
    [STAThread] public static void Main(string[] args){
        if(!args.Contains("--ui"))Console.InputEncoding=new UTF8Encoding(true);
        if(args.Contains("--live")){
            var last=Updates.Latest(new Version(1,0,1,0));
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
        var p=Engine.Start("run",Engine.Config(c,feed.Nodes[0]),Console.WriteLine);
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
        }finally{Engine.Stop(p);}
        if(args.Contains("--ui"))Ui(a.Replace("#Test","#%F0%9F%87%AB%F0%9F%87%AE%20Finland%20%C2%B7%20Demo"),c.Port);
    }
    static void CheckUpdater(){
        string meta="v1.10.0\nfalse\nfalse\nPlusInternet.exe\n123\n50000000\nsha256:"+new string('a',64)+"\n";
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
                await web.ExecuteScriptAsync("send('disconnect')");
                await System.Threading.Tasks.Task.Delay(500);
                Assert(await web.ExecuteScriptAsync("state.phase==='idle'")=="true");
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
                Console.WriteLine("WebView2 import, routing, proxy, update settings and deferral OK");
                app.Close();
            }catch(Exception err){Console.WriteLine(err);Environment.Exit(1);}
        };
        Application.Run(app);
    }
}


