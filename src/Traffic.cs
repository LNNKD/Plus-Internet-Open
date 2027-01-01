using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Map=System.Collections.Generic.Dictionary<string,object>;

internal sealed class Traffic:IDisposable {
    readonly CancellationTokenSource stop=new CancellationTokenSource();
    readonly string secret=Guid.NewGuid().ToString("N");
    readonly int port;
    readonly Queue<long[]> window=new Queue<long[]>();
    internal Traffic(int exclude){
        for(int i=0;i<10;i++){
            var server=new TcpListener(IPAddress.Loopback,0);
            server.Start();port=((IPEndPoint)server.LocalEndpoint).Port;server.Stop();
            if(port!=exclude)return;
        }
        throw new IOException();
    }
    internal Map Options(){
        return Import.M("clash_api",Import.M("external_controller","127.0.0.1:"+port,"secret",secret));
    }
    // /traffic delivers independent byte deltas on a one-second tick, not cumulative totals.
    internal double[] Average(long down,long up){
        window.Enqueue(new[]{down,up});if(window.Count>5)window.Dequeue();
        double a=0,b=0;
        foreach(var item in window){a+=item[0];b+=item[1];}
        return new[]{a*8e-6/window.Count,b*8e-6/window.Count};
    }
    internal async Task Watch(Action<double[]> publish){
        var token=stop.Token;
        while(!token.IsCancellationRequested){
            try{
                using(var h=new HttpClientHandler{UseProxy=false,UseCookies=false,AllowAutoRedirect=false})
                using(var client=new HttpClient(h){Timeout=TimeSpan.FromSeconds(6)}){
                    client.DefaultRequestHeaders.Authorization=new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer",secret);
                    using(var r=await client.GetAsync("http://127.0.0.1:"+port+"/traffic",HttpCompletionOption.ResponseHeadersRead,token)){
                        r.EnsureSuccessStatusCode();
                        using(var reader=new StreamReader(await r.Content.ReadAsStreamAsync()))
                        using(token.Register(()=>r.Dispose())){
                            while(!token.IsCancellationRequested){
                                var read=reader.ReadLineAsync();
                                if(await Task.WhenAny(read,Task.Delay(5000,token))!=read)throw new IOException();
                                string row=await read;
                                if(row==null||row.Length>256)throw new IOException();
                                var values=Settings.Json().Deserialize<Dictionary<string,long>>(row);
                                if(!token.IsCancellationRequested)publish(Average(values["down"],values["up"]));
                            }
                        }
                    }
                }
            }catch{
                if(token.IsCancellationRequested)return;
                window.Clear();publish(null);
            }
            if(!token.IsCancellationRequested)await Task.Delay(1500);
        }
    }
    public void Dispose(){stop.Cancel();}
}
