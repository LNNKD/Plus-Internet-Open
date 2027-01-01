using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

// Each probe has its own authenticated loopback listener and exactly one outbound.
// The clock starts after the listener is ready. A TCP accept by the TUN is not a result.
internal static class Latency {
    const string Destination="www.gstatic.com";
    internal static string Config(Node server,int port,string password){
        var inbound=Import.M("type","http","listen","127.0.0.1","listen_port",port,
            "users",new[]{Import.M("username","probe","password",password)});
        var config=Import.M("log",Import.M("level","error"),"inbounds",new[]{inbound},
            "dns",Import.M("servers",new[]{Import.M("type","local","tag","system")}),
            "outbounds",new[]{server.Outbound},"route",Import.M("auto_detect_interface",true,
            "default_domain_resolver","system","final","vpn"));
        return Settings.Json().Serialize(config);
    }
    static void Write(Stream stream,string text){
        var bytes=Encoding.ASCII.GetBytes(text);stream.Write(bytes,0,bytes.Length);
    }
    internal static void RequireStatus(Stream stream,int code){
        var header=new StringBuilder();int tail=0;
        for(int i=0;i<16384;i++){
            int b=stream.ReadByte();if(b<0)throw new EndOfStreamException();
            header.Append((char)b);
            tail=(tail<<8)|b;
            if(tail==0x0d0a0d0a){
                string line=header.ToString().Split('\r')[0];
                var fields=line.Split(' ');
                if(fields.Length<2||!fields[0].StartsWith("HTTP/1.")||fields[1]!=code.ToString())throw new InvalidDataException();
                return;
            }
        }
        throw new InvalidDataException();
    }
    static long Request(TcpClient tcp,string password,CancellationToken cancel){
        using(var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel))
        using(timeout.Token.Register(tcp.Close)){
            timeout.CancelAfter(6000);
            var conn=tcp.GetStream();
            string auth=Convert.ToBase64String(Encoding.ASCII.GetBytes("probe:"+password));
            var watch=Stopwatch.StartNew();
            Write(conn,"CONNECT "+Destination+":443 HTTP/1.1\r\nHost: "+Destination+":443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n");
            RequireStatus(conn,200);
            using(var tls=new SslStream(conn,false)){
                tls.AuthenticateAsClient(Destination,null,SslProtocols.Tls12,false);
                Write(tls,"GET /generate_204 HTTP/1.1\r\nHost: "+Destination+"\r\nConnection: close\r\n\r\n");
                RequireStatus(tls,204);
                return Math.Max(1L,(long)Math.Round(watch.Elapsed.TotalMilliseconds));
            }
        }
    }
    static TcpClient Open(Process process,int port,CancellationToken cancel){
        var timer=Stopwatch.StartNew();
        while(!process.HasExited&&timer.ElapsedMilliseconds<4000){
            cancel.ThrowIfCancellationRequested();
            var tcp=new TcpClient{NoDelay=true};
            try{tcp.Connect(IPAddress.Loopback,port);return tcp;}
            catch(SocketException){tcp.Dispose();cancel.WaitHandle.WaitOne(45);}
        }
        throw new IOException();
    }
    internal sealed class Result {
        public long[] samples;
        public long? median;
        public string error;
    }
    internal static Result Measure(Node server,CancellationToken cancel,int attempts=3){
        cancel.ThrowIfCancellationRequested();
        var socket=new TcpListener(IPAddress.Loopback,0);socket.Start();
        int port=((IPEndPoint)socket.LocalEndpoint).Port;socket.Stop();
        string password=Guid.NewGuid().ToString("N");
        string error="Нет ответа";
        var p=Engine.Start("run",Config(server,port,password),line=>{
            if(line.IndexOf("certificate",StringComparison.OrdinalIgnoreCase)>=0||line.Contains("x509"))error="TLS";
            else if(line.IndexOf("FATAL",StringComparison.OrdinalIgnoreCase)>=0)error="Профиль";
        });
        var samples=new List<long>();
        try{
            for(int i=0;i<attempts;i++){
                cancel.ThrowIfCancellationRequested();
                try{using(var tcp=Open(p,port,cancel))samples.Add(Request(tcp,password,cancel));}
                catch(AuthenticationException){error="TLS";break;}
                catch(Exception){cancel.ThrowIfCancellationRequested();if(p.HasExited||error=="TLS"||i==1&&samples.Count==0)break;}
            }
        }finally{Engine.Stop(p);}
        samples.Sort();var values=samples.ToArray();
        return new Result{samples=values,median=values.Length>0?(long?)Median(values):null,error=values.Length==0?error:null};
    }
    internal static long Median(long[] samples){
        int count=samples.Length;
        if(count==0)throw new ArgumentException();
        return (samples[(count-1)/2]+samples[count/2]+1)/2;
    }
}
