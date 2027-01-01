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
                Console.WriteLine("WebView2 import, routing, proxy start and stop OK");
                app.Close();
            }catch(Exception err){Console.WriteLine(err);Environment.Exit(1);}
        };
        Application.Run(app);
    }
}


