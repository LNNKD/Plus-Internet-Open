using System;
using System.IO;
using System.Net;
using System.Net.Http;

using System.Linq;
using System.Reflection;
using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using System.Threading.Tasks;
using System.Security.Principal;
using System.Collections.Generic;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Map=System.Collections.Generic.Dictionary<string,object>;

partial class App:Form {
    const string LocalSite="https://plus.localhost/";
    internal readonly WebView2 view=new WebView2();
    Settings c;
    NotifyIcon tray;
    Process core;
    bool exit,importing,pending,testing,starting,ipPending,auto;
    string diagnostic;
    System.Threading.CancellationTokenSource probes;
    long? since;
    string ip,report;
    int generation;
    Map pings=new Map();
    string[] apps;
    Timer timer=new Timer{Interval=1000};
    Traffic traffic;
    double[] rate;
    static bool Admin {get{return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);}}
    Node Selected {get{
        var f=c.Feeds.ElementAtOrDefault(c.FeedIndex);
        return f==null?null:f.Nodes.ElementAtOrDefault(c.ServerIndex);
    }}
    static string Id(int i,int j){return i+"-"+j;}
    public App(Settings settings,bool connect,bool test=false){
        c=settings;auto=connect;testMode=test;Text="PlusVPN";ClientSize=new Size(960,708);MinimumSize=new Size(800,630);
        StartPosition=FormStartPosition.CenterScreen;
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        BackColor=Color.FromArgb(10,10,10);
        view.Dock=DockStyle.Fill;view.DefaultBackgroundColor=BackColor;Controls.Add(view);
        if(!test){
            var menu=new ContextMenuStrip();
            tray=new NotifyIcon{Icon=Icon,Text="PlusVPN · локальный профиль",ContextMenuStrip=menu,Visible=true};
            tray.DoubleClick+=(s,e)=>Restore();
            menu.Items.Add("Открыть",null,(s,e)=>Restore());
            menu.Items.Add("Отключить",null,(s,e)=>{Disconnect();Post();});
            menu.Items.Add("Выход",null,(s,e)=>Quit());
        }
        FormClosing+=(s,e)=>{
            if(installing&&!exit){e.Cancel=true;return;}
            if(c.Minimize&&!exit&&!test&&e.CloseReason==CloseReason.UserClosing){e.Cancel=true;Hide();return;}
            if(probes!=null)probes.Cancel();releaseClock.Stop();Updates.Discard(staged);
            timer.Stop();Disconnect();if(tray!=null)tray.Dispose();
        };
        timer.Tick+=(s,e)=>Tick();
        releaseClock.Tick+=async(s,e)=>{if(c.AutoUpdate)await CheckRelease(false);};
        Shown+=async(s,e)=>{
            try{await Init(test);}
            catch(Exception err){
                if(test){Console.WriteLine(err);Environment.Exit(1);}
                MessageBox.Show("Не удалось открыть интерфейс. Проверьте WebView2 Runtime и перезапустите PlusInternet.exe.","PlusVPN");Quit();
            }
        };
    }
    void Restore(){Show();WindowState=FormWindowState.Normal;Activate();}
    void Quit(){exit=true;Close();}
    async Task Init(bool test){
        var folder=test?Path.GetFullPath("build/WebViewTest"):Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PlusInternetOpen","View");
        var env=await CoreWebView2Environment.CreateAsync(null,folder);
        await view.EnsureCoreWebView2Async(env);var web=view.CoreWebView2;
        web.Settings.AreDevToolsEnabled=false;web.Settings.AreDefaultContextMenusEnabled=false;
        web.Settings.AreBrowserAcceleratorKeysEnabled=false;web.Settings.IsPasswordAutosaveEnabled=false;
        web.Settings.IsGeneralAutofillEnabled=false;web.Settings.IsStatusBarEnabled=false;
        web.Settings.AreHostObjectsAllowed=false;
        web.NewWindowRequested+=(s,e)=>e.Handled=true;
        web.NavigationStarting+=(s,e)=>e.Cancel=e.Uri!=LocalSite;
        web.PermissionRequested+=(s,e)=>e.State=CoreWebView2PermissionState.Deny;
        web.AddWebResourceRequestedFilter("*",CoreWebView2WebResourceContext.All);
        web.WebResourceRequested+=(s,e)=>{
            var uri=new Uri(e.Request.Uri);
            var path=uri.AbsolutePath;
            string name=path=="/"?"index.html":Path.GetFileName(path);
            string mime=name=="index.html"?"text/html; charset=utf-8":name=="ping.png"?"image/png":name.EndsWith(".ttf")?"font/ttf":name.EndsWith(".woff2")?"font/woff2":null;
            var stream=mime!=null&&uri.Host=="plus.localhost"?Assembly.GetExecutingAssembly().GetManifestResourceStream(name):null;
            e.Response=stream==null?env.CreateWebResourceResponse(null,404,"Not Found",""):env.CreateWebResourceResponse(stream,200,"OK","Content-Type: "+mime+"\r\nCache-Control: no-store");
        };
        web.WebMessageReceived+=async(s,e)=>{
            if(e.Source!=LocalSite)return;
            try{var msg=Settings.Json().Deserialize<Map>(e.WebMessageAsJson);await Dispatch(msg);}
            catch{Post("error","Не удалось выполнить действие. Проверьте настройки и доступ к файлам.");}
        };
        web.Navigate(LocalSite);
    }
    void Send(object msg){
        if(!IsDisposed&&view.CoreWebView2!=null)view.CoreWebView2.PostWebMessageAsJson(Settings.Json().Serialize(msg));
    }
    void Post(string action="",string notice=""){
        if(IsDisposed)return;
        var profiles=c.Feeds.SelectMany((f,i)=>f.Nodes.Select((n,j)=>new{
            id=Id(i,j),source=i,name=n.Name,host=n.Host,port=n.Port,transport=n.Type,
            security=n.Outbound.ContainsKey("tls")?(((Map)n.Outbound["tls"]).ContainsKey("reality")?"reality":"tls"):"none"
        })).ToArray();
        var groups=c.Feeds.Select((f,i)=>new{index=i,title=f.Title,count=f.Nodes.Count}).ToArray();
        var sources=c.Feeds.Select((f,i)=>new{index=i,host=f.Name,remote=f.Url!=null,enabled=f.SendHwid,agent=f.UserAgent,cleared=f.Cleared,count=f.Nodes.Count}).Where(f=>f.remote).ToArray();
        Send(new{action,notice,groups,sources,version=Updates.Label,update=UpdateState(),profiles,selected=Id(c.FeedIndex,c.ServerIndex),appearance=c.Appearance,
            rules=new{enabled=c.Split},routing=c.Routing,admin=Admin,tray=c.Minimize,mode=c.Tun?"tun":"proxy",port=c.Port,
            phase=starting?"starting":core!=null?"online":"idle",since,rate,ip,ipPending,pings,pending,apps,testing,diagnostic,
            importing,hasSubscription=c.Feeds.Any(f=>f.Url!=null),importReport=report});
    }
    void Tick(){
        if(core==null)return;
        if(core.HasExited){Disconnect();Post("error","Ядро остановилось. Проверьте сервер и настройки сети.");return;}
    }
    async void Observe(Traffic reader){
        await reader.Watch(values=>{
            if(traffic!=reader||IsDisposed)return;
            rate=values;Send(new{action="stats",rate});
        });
    }
    void Disconnect(){
        generation++;starting=false;ip=null;ipPending=false;since=null;timer.Stop();rate=null;
        if(traffic!=null){var prior=traffic;traffic=null;prior.Dispose();}
        var p=core;core=null;Engine.Stop(p);
    }
    async Task Connect(){
        if(starting||core!=null||importing||Selected==null)return;
        if(testing||pending){Post("error","Сначала завершите проверку серверов.");return;}
        if(c.Tun&&!Admin){
            c.Save();
            try{Process.Start(new ProcessStartInfo(Updates.Launcher??Application.ExecutablePath,"--connect"){UseShellExecute=true,Verb="runas"});Quit();}
            catch{Post("error","Для TUN нужны права администратора. Можно выбрать локальный прокси.");}
            return;
        }
        int ticket=++generation;starting=true;ip=null;ipPending=false;Post();
        try{
            traffic=new Traffic(c.Port);
            string config=Engine.Config(c,Selected,traffic.Options());
            await Task.Run(()=>{Engine.CheckFiles();Engine.Validate(config,l=>{});});
            if(ticket!=generation)return;
            core=Engine.Start("run",config,l=>{});
            await Task.Delay(1300);
            if(ticket!=generation)return;
            if(core.HasExited)throw new IOException();
            starting=false;since=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();timer.Start();Observe(traffic);Post();
        }catch(Exception e){
            if(ticket!=generation)return;
            Disconnect();
            Post("error",e is FormatException?"Ядро не приняло настройки сервера. Проверьте транспорт и правила.":
                e is InvalidOperationException?"Проверьте правила VPN. Для процессов нужен TUN.":
                "Не удалось запустить ядро. Проверьте файлы, порт и другие активные VPN.");
        }
    }
    internal Func<HttpMessageHandler> TestProvider {get;set;}
    async Task ReadFeeds(string link,bool useId=false,string agent=null){
        importing=true;report=null;Post("importing");
        try{
            int ok=0,bad=0,skipped=0,total=0;
            string reason=null;
            var urls=link==null?c.Feeds.Where(f=>f.Url!=null).Select(f=>f.Url).ToArray():new[]{link};
            foreach(var value in urls){
                Feed f;
                var saved=c.Feeds.FirstOrDefault(x=>x.Url==value);
                bool enabled=link==null?saved!=null&&saved.SendHwid:useId;
                try{f=await Import.Load(value,c,enabled,testMode&&TestProvider!=null?TestProvider():null,
                    link==null&&saved!=null?saved.UserAgent:agent,saved!=null&&saved.PreferCore);}
                catch(SubscriptionError err){reason=err.Message;bad++;continue;}
                catch{bad++;continue;}
                var prev=Selected;
                int index=f.Url==null?-1:c.Feeds.FindIndex(x=>x.Url==f.Url);
                if(index<0){c.Feeds.Add(f);c.FeedIndex=c.Feeds.Count-1;c.ServerIndex=0;}
                else{
                    f.Alias=c.Feeds[index].Alias;c.Feeds[index]=f;
                    if(c.FeedIndex==index)c.ServerIndex=Math.Max(0,f.Nodes.FindIndex(n=>prev!=null&&prev.Name==n.Name&&prev.Type==n.Type));
                }
                ok++;total+=f.Nodes.Count;skipped+=f.Skipped;
            }
            importing=false;
            if(ok==0){
                report=reason??"Не удалось загрузить серверы. Проверьте HTTPS-ссылку, срок действия и формат подписки.";
                Post("importError",report);return;
            }
            c.RepairFeeds();c.Save();pings.Clear();diagnostic=null;
            report="Загружено серверов — "+total+"."+(skipped>0?" Пропущено записей — "+skipped+".":"")+(bad>0?" Не удалось обновить подписок — "+bad+".":"");
            if(reason!=null)report+=" "+reason;
            Post("imported");
        }finally{importing=false;}
    }
    async Task CheckIp(){
        if(ipPending)return;
        int ticket=generation;ipPending=true;Post();
        try{
            using(var h=new HttpClientHandler{UseProxy=core!=null&&!c.Tun,Proxy=new WebProxy("127.0.0.1",c.Port),AllowAutoRedirect=false})
            using(var client=new HttpClient(h){Timeout=TimeSpan.FromSeconds(9)}){
                var value=(await client.GetStringAsync("https://api.ipify.org")).Trim();
                if(ticket==generation)ip=IPAddress.Parse(value).ToString();
            }
        }catch{if(ticket==generation)ip="Недоступен";}
        if(ticket==generation){ipPending=false;Post();}
    }
    internal Func<Node,Latency.Result> TestProbe {get;set;}
    Latency.Result Probe(Node node,System.Threading.CancellationToken cancel){
        if(testMode&&TestProbe!=null)return TestProbe(node);
        return Latency.Measure(node,cancel);
    }
    async Task Measure(){
        if(pending){probes.Cancel();return;}
        if(importing||testing||starting)return;
        var list=c.Feeds.SelectMany((f,i)=>f.Nodes.Select((n,j)=>new{id=Id(i,j),node=n})).ToArray();
        if(list.Length==0)return;
        Engine.InitJob();
        var cancel=new System.Threading.CancellationTokenSource();
        probes=cancel;pending=true;pings.Clear();Post();
        var last=Stopwatch.StartNew();
        try{
            await Task.Run(()=>Engine.CheckFiles());
            int ix=0;
            Func<Task> worker=async delegate{
                while(!cancel.IsCancellationRequested&&ix<list.Length){
                    var n=list[ix++];
                    try{
                        var result=await Task.Run(()=>Probe(n.node,cancel.Token));
                        if(cancel.IsCancellationRequested)return;
                        pings[n.id]=result;
                    }catch(OperationCanceledException){return;}
                    catch{pings[n.id]=new Latency.Result{samples=new long[0],error="Ошибка"};}
                    if(last.ElapsedMilliseconds>300&&!IsDisposed){
                        Send(new{action="probes",pings});last.Restart();
                    }
                }
            };
            await Task.WhenAll(Enumerable.Range(0,Math.Min(4,list.Length)).Select(i=>worker()));
        }finally{
            bool stopped=cancel.IsCancellationRequested;
            pending=false;probes=null;cancel.Dispose();Post("",stopped?"Проверка остановлена.":"");
        }
    }
    async Task Diagnose(){
        if(testing||starting||importing||pending){Post("error","Дождитесь завершения текущей операции.");return;}
        var node=Selected;
        if(node==null){Post("error","Сначала добавьте сервер.");return;}
        testing=true;diagnostic=null;Post();
        bool valid=false;
        try{
            var json=Engine.Config(c,node);
            await Task.Run(()=>{Engine.CheckFiles();Engine.Validate(json,l=>{});});
            valid=true;
            var result=await Task.Run(()=>Probe(node,System.Threading.CancellationToken.None));
            if(Selected!=node)return;
            pings[Id(c.FeedIndex,c.ServerIndex)]=result;
            diagnostic=result.median.HasValue?"Настройки приняты. HTTPS через сервер • "+result.median+" мс, ответов "+result.samples.Length+" из 3.":
                result.error=="TLS"?"Настройки приняты. Не удалось подтвердить сертификат TLS. Проверьте имя сервера в подписке.":
                "Настройки приняты. Тестовый сайт не ответил через этот сервер.";
        }catch{diagnostic=valid?"Не удалось выполнить проверку HTTPS.":"Ядро не приняло настройки. Проверьте сервер и правила.";}
        finally{testing=false;Post();}
    }
    async Task Dispatch(Map m){
        string cmd=Import.S(m,"cmd");
        if(installing)return;
        switch(cmd){
            case "init":
                Post("init");
                if(auto){auto=false;await Connect();}
                if(!testMode&&!releaseClock.Enabled){releaseClock.Start();if(c.AutoUpdate)await CheckRelease(false);}
                return;
            case "autoUpdate":
                c.AutoUpdate=(bool)m["enabled"];c.Save();Post();
                if(c.AutoUpdate&&!testMode)await CheckRelease(false);
                return;
            case "checkUpdate":await CheckRelease(true);return;
            case "installUpdate":await InstallRelease();return;
            case "exit":Quit();return;
            case "disconnect":Disconnect();Post();return;
            case "connect":await Connect();return;
            case "checkIp":await CheckIp();return;
            case "ping":await Measure();return;
            case "test":await Diagnose();return;
            case "renameFeed":{
                if(importing||starting){Post("error","Дождитесь завершения загрузки.");return;}
                var feed=c.Feeds[Convert.ToInt32(m["index"])];
                feed.Alias=Import.CleanTitle(Import.S(m,"name"));c.Save();Post("renamed","Название сохранено.");return;
            }
            case "setAppearance":c.Appearance=(Map)m["appearance"];c.Save();Post();return;
            case "traySetting":c.Minimize=(bool)m["enabled"];c.Save();Post();return;
            case "listApps":
                var names=new List<string>();
                foreach(var proc in Process.GetProcesses())using(proc){try{if(proc.Id>4)names.Add(proc.ProcessName+".exe");}catch{}}
                apps=names.Distinct().OrderBy(x=>x).ToArray();Post("apps");return;
            case "exportRouting":
                using(var dialog=new SaveFileDialog{FileName="Plus-Routing.json",Filter="Профиль (*.json)|*.json",DefaultExt="json"}){
                    if(dialog.ShowDialog(this)==DialogResult.OK){File.WriteAllText(dialog.FileName,Settings.Json().Serialize(m["routing"]));Post("routingExported");}
                }return;
        }
        if(starting||importing||testing){Post("error","Дождитесь окончания операции.");return;}
        if(core!=null&&cmd!="select"){Post("error","Сначала отключите соединение.");return;}
        if(pending&&(cmd=="select"||cmd=="remove"||cmd=="clearServers"||cmd=="import"||cmd=="hwid"||cmd=="forgetEmpty"||cmd=="refreshSubscriptions")){Post("error","Идёт проверка задержки.");return;}
        switch(cmd){
            case "import":await ReadFeeds(Import.S(m,"link"),m.ContainsKey("hwid")&&(bool)m["hwid"],Import.S(m,"agent"));return;
            case "clearServers":{
                if(Selected==null||Convert.ToInt32(m["count"])!=c.Feeds.Sum(f=>f.Nodes.Count)||
                    Convert.ToInt32(m["subscriptions"])!=c.Feeds.Count(f=>f.Url!=null)){
                    Post("error","Список изменился. Откройте очистку заново.");return;
                }
                c.ClearServers((bool)m["forget"]);
                report=null;diagnostic=null;pings.Clear();
                Post("cleared","Список серверов очищен.");return;
            }
            case "forgetEmpty":{
                int i=Convert.ToInt32(m["index"]);
                if(c.Feeds[i].Nodes.Count!=0)throw new InvalidOperationException();
                c.Feeds.RemoveAt(i);if(c.FeedIndex>i)c.FeedIndex--;
                c.RepairFeeds();pings.Clear();report=null;c.Save();Post("hwidSaved","Пустая подписка удалена.");return;
            }
            case "hwid":{
                var f=c.Feeds[Convert.ToInt32(m["index"])];
                if(f.Url==null)throw new FormatException();
                bool enable=(bool)m["enabled"];
                if(!enable&&f.SendHwid){f.SendHwid=false;c.Save();}
                if(m.ContainsKey("agent")||enable)await ReadFeeds(f.Url,enable,m.ContainsKey("agent")?Import.S(m,"agent"):f.UserAgent);
                else Post("hwidSaved","Отправка HWID выключена для этой подписки.");
                return;
            }
            case "refreshSubscriptions":await ReadFeeds(null);return;
            case "transport":c.Tun=Import.S(m,"mode")=="tun";diagnostic=null;c.Save();Post("transport");return;
            case "select":case "remove":{
                var id=Import.S(m,"id").Split('-');int i=int.Parse(id[0]),j=int.Parse(id[1]);
                var n=c.Feeds[i].Nodes[j];diagnostic=null;
                if(cmd=="select"){
                    bool restart=core!=null;
                    if(restart)Disconnect();
                    c.FeedIndex=i;c.ServerIndex=j;c.Save();Post("selected");if(restart)await Connect();
                }else{
                    var selected=Selected;c.Feeds[i].Nodes.Remove(n);if(c.Feeds[i].Nodes.Count==0)c.Feeds.RemoveAt(i);
                    c.FeedIndex=Math.Max(0,c.Feeds.FindIndex(f=>f.Nodes.Contains(selected)));
                    c.ServerIndex=c.Feeds.Count==0?0:Math.Max(0,c.Feeds[c.FeedIndex].Nodes.IndexOf(selected));
                    c.RepairFeeds();report=null;pings.Clear();c.Save();Post("removed");
                }return;
            }
            case "saveRouting":{
                var routing=Settings.Json().ConvertToType<Presets>(m["routing"]);
                var p=routing.profiles.Single(x=>x.id==routing.activeId);
                if(routing.profiles.Length>16||routing.profiles.Any(x=>x.entries.Length>1500))throw new FormatException();
                c.Split=(bool)m["enabled"];c.Routing=routing;c.RussianVpn=p.russianSites;diagnostic=null;
                c.Save();Post("routing");return;
            }
        }
    }
    [STAThread] static void Main(string[] args){
        if(args.Contains("--probe")){
            try{
                Engine.CheckFiles();
                if(!Settings.Resource("index.html").Contains("importDialog"))throw new InvalidDataException();
                Settings.Fresh();Assembly.Load("YamlDotNet");Assembly.Load("Microsoft.Web.WebView2.WinForms");
                CoreWebView2Environment.GetAvailableBrowserVersionString(null);
            }catch{Environment.ExitCode=1;}
            return;
        }
        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        try{
            using(var mutex=new System.Threading.Mutex(false,@"Local\PlusInternetOpen-"+WindowsIdentity.GetCurrent().User.Value)){
                bool acquired=false;
                try{acquired=mutex.WaitOne(args.Contains("--updated")?30000:args.Contains("--connect")?10000:0);}catch(System.Threading.AbandonedMutexException){acquired=true;}
                if(!acquired){MessageBox.Show("PlusVPN уже запущен. Откройте его рядом с часами.");return;}
                try{Application.Run(new App(Settings.Load(),args.Contains("--connect")));}finally{mutex.ReleaseMutex();}
            }
        }catch{MessageBox.Show("Не удалось открыть приложение. Проверьте доступ к локальному профилю Windows.","PlusVPN");}
    }
}
