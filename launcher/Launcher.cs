using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Windows.Forms;
using System.Linq;

class Launcher {
    static string Hash(Stream stream){
        using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
    }
    static bool Valid(string dir,string[] manifest){
        if(!Directory.Exists(dir)||(File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)return false;
        foreach(var line in manifest){
            var file=Path.Combine(dir,line.Substring(65));
            if(!File.Exists(file)||(File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0)return false;
            using(var f=File.OpenRead(file))if(Hash(f)!=line.Substring(0,64))return false;
        }
        return !Directory.EnumerateFiles(dir).Any(f=>!manifest.Any(l=>l.Substring(65)==Path.GetFileName(f)));
    }
    static string Prepare(Assembly assembly){
        var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PlusInternetOpen","runtime");
        Directory.CreateDirectory(root);
        string[] manifest;string id;
        using(var s=assembly.GetManifestResourceStream("manifest")){
            id=Hash(s).Substring(0,16);s.Position=0;
            using(var r=new StreamReader(s))manifest=r.ReadToEnd().Split(new[]{'\n','\r'},StringSplitOptions.RemoveEmptyEntries);
        }
        var dir=Path.Combine(root,assembly.GetName().Version.ToString(3)+"-"+id);
        if(Valid(dir,manifest))return dir;
        // Never replace a directory that may belong to a running client.
        if(Directory.Exists(dir))dir+="-"+Guid.NewGuid().ToString("N");
        string tmp=Path.Combine(root,"extract-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmp);
        using(var s=assembly.GetManifestResourceStream("bundle"))
        using(var z=new ZipArchive(s,ZipArchiveMode.Read)){
            foreach(var e in z.Entries){
                if(!manifest.Any(l=>l.Substring(65)==e.FullName)||Path.GetFileName(e.FullName)!=e.FullName)throw new InvalidDataException();
                using(var output=new FileStream(Path.Combine(tmp,e.FullName),FileMode.CreateNew,FileAccess.Write))
                using(var input=e.Open())input.CopyTo(output);
            }
        }
        if(!Valid(tmp,manifest))throw new InvalidDataException();
        try{Directory.Move(tmp,dir);}catch(IOException){if(!Valid(dir,manifest))throw;}
        return dir;
    }
    [STAThread] static int Main(string[] args){
        bool probe=args.Contains("--probe");
        try{
            var self=Assembly.GetExecutingAssembly();
            string path=Prepare(self);
            var info=new ProcessStartInfo(Path.Combine(path,"PlusClient.exe"),probe?"--probe":args.Contains("--connect")?"--connect":args.Contains("--updated")?"--updated":""){
                UseShellExecute=false,WorkingDirectory=path
            };
            info.EnvironmentVariables["PLUS_OPEN_LAUNCHER"]=self.Location;
            using(var p=Process.Start(info)){
                if(probe)return p.WaitForExit(20000)?p.ExitCode:2;
            }
            return 0;
        }catch{
            if(!probe)MessageBox.Show("Не удалось запустить Plus Internet. Проверьте свободное место и доступ к локальной папке Windows.","Plus Internet");
            return 1;
        }
    }
}
