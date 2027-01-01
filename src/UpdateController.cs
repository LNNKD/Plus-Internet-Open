using System;
using System.IO;
using System.Windows.Forms;
using System.Threading.Tasks;

partial class App {
    readonly Timer releaseClock=new Timer{Interval=6*60*60*1000};
    string updateStatus="idle",updateText="Проверка при запуске и каждые 6 часов.";
    bool testMode,installing,checking;
    internal Release release;
    internal string staged;
    object UpdateState(){
        return new {status=updateStatus,message=updateText,enabled=c.AutoUpdate,
            version=release==null?null:release.Label,ready=staged!=null&&!installing,busy=checking||installing};
    }
    void UpdateMessage(string status,string message){
        updateStatus=status;updateText=message;Post("update");
    }
    async Task CheckRelease(bool manual){
        if(checking||installing||testMode||staged!=null)return;
        if(!File.Exists(Updates.Cli)){UpdateMessage("error","Для приватных релизов нужен GitHub CLI. Установите его и выполните gh auth login.");return;}
        if(!File.Exists(Updates.Launcher)){UpdateMessage("error","Откройте приложение через PlusInternet.exe.");return;}
        // Elevated sessions can check and stage releases, but must confirm installation.
        checking=true;
        UpdateMessage("checking","Проверяем GitHub Releases…");
        string status="current",message="Установлена последняя версия.";
        try{
            release=await Task.Run(()=>Updates.Latest(Updates.Current));
            if(release!=null&&(manual||c.AutoUpdate)&&!IsDisposed){
                UpdateMessage("downloading","Скачиваем версию "+release.Label+"…");
                var folder=Path.GetDirectoryName(Updates.Launcher);
                var newFile=await Task.Run(()=>Updates.Download(release,folder));
                if(IsDisposed){Updates.Discard(newFile);return;}
                staged=newFile;status="ready";message="Версия "+release.Label+" готова к установке.";
            }
        }catch(UnauthorizedAccessException){status="error";message="Нет доступа к папке приложения. Переместите EXE в свою папку.";}
        catch(InvalidDataException){status="error";message="Релиз не прошёл проверку. Текущая версия сохранена.";}
        catch{status="error";message="GitHub недоступен. Проверьте сеть и вход в GitHub CLI с доступом к LNNKD/Plus-Internet-Open.";}
        finally{checking=false;UpdateMessage(status,message);}
    }
    async Task InstallRelease(){
        if(staged==null||checking||installing||testMode)return;
        if(starting||core!=null||importing||testing||pending){Post("error","Дождитесь завершения операции и отключите VPN.");return;}
        if(Admin&&MessageBox.Show(this,"Приложение запущено с правами администратора. Установить версию "+release.Label+" из LNNKD/Plus-Internet-Open и перезапустить клиент?","Обновление Plus Internet",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes){
            Post("postponed");return;
        }
        installing=true;UpdateMessage("installing","Проверяем файлы и перезапускаем приложение…");
        try{
            await Task.Run(()=>Updates.Apply(staged,release));
            staged=null;Quit();
        }catch{
            installing=false;Updates.Discard(staged);staged=null;
            UpdateMessage("error","Не удалось установить обновление. Закройте другие копии и повторите проверку.");
        }
    }
}
