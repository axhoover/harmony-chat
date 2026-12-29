# Throwaway driver: start the probe, paste a picture into its message box, drop a file
# from Explorer-like OLE drag, and print what the probe saw.
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Threading;
using System.Windows.Forms; using System.Drawing; using System.Drawing.Imaging;
public static class Drv {
  [DllImport("user32.dll")] static extern bool SetCursorPos(int x,int y);
  [DllImport("user32.dll")] static extern void mouse_event(uint f,int dx,int dy,uint d,UIntPtr e);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L,T,R,B; }
  public static void Click(int x,int y){ SetCursorPos(x,y); Thread.Sleep(100); mouse_event(2,0,0,0,UIntPtr.Zero); Thread.Sleep(50); mouse_event(4,0,0,0,UIntPtr.Zero);}
  public static void CtrlV(){ keybd_event(0x11,0,0,UIntPtr.Zero); keybd_event(0x56,0,0,UIntPtr.Zero); Thread.Sleep(30); keybd_event(0x56,0,2,UIntPtr.Zero); keybd_event(0x11,0,2,UIntPtr.Zero);}
  static Bitmap Pic(){ var b=new Bitmap(64,48); using(var g=Graphics.FromImage(b)) g.Clear(Color.Red); return b; }
  public static void SetImage(){ Clipboard.SetImage(Pic()); }
  public static void SetImageWithPng(){
    var d=new DataObject(); var b=Pic(); d.SetImage(b);
    var ms=new MemoryStream(); b.Save(ms, ImageFormat.Png); d.SetData("PNG", false, ms);
    Clipboard.SetDataObject(d, true);
  }
  public static void Shot(string path){ var bmp=new Bitmap(Screen.PrimaryScreen.Bounds.Width, Screen.PrimaryScreen.Bounds.Height); using(var g=Graphics.FromImage(bmp)) g.CopyFromScreen(0,0,0,0,bmp.Size); bmp.Save(path, ImageFormat.Png); }
  public static string ControlDrag(string path){
     var got = "nothing";
     var tgt = new Form(); tgt.StartPosition=FormStartPosition.Manual; tgt.Location=new Point(300,200); tgt.Size=new Size(400,300); tgt.AllowDrop=true; tgt.Text="target";
     tgt.DragEnter += (s,e)=>{ got="enter"; e.Effect=DragDropEffects.Copy; };
     tgt.DragOver += (s,e)=>{ e.Effect=DragDropEffects.Copy; };
     tgt.DragDrop += (s,e)=>{ var f=(string[])e.Data.GetData(DataFormats.FileDrop); got="drop:"+(f==null?"null":string.Join(",",f)); };
     tgt.Show(); Application.DoEvents(); Thread.Sleep(500); Application.DoEvents();
     var r = Drag(path, 60, 700, 500, 350);
     Application.DoEvents(); tgt.Close();
     return r + " " + got;
  }
  public static string Drag(string path,int sx,int sy,int tx,int ty){
     var f=new Form(); f.StartPosition=FormStartPosition.Manual; f.Location=new Point(sx-40,sy-40); f.Size=new Size(80,80); f.TopMost=true; f.Show(); Application.DoEvents();
     SetCursorPos(sx,sy); Thread.Sleep(100); mouse_event(2,0,0,0,UIntPtr.Zero);
     for(int i=0;i<10;i++){ Thread.Sleep(30); Application.DoEvents(); }
     Console.WriteLine("button down seen: " + (Control.MouseButtons & MouseButtons.Left));
     var t=new Thread(()=>{ Thread.Sleep(600); for(int i=1;i<=40;i++){ SetCursorPos(sx+(tx-sx)*i/40, sy+(ty-sy)*i/40); mouse_event(1,0,0,0,UIntPtr.Zero); Thread.Sleep(40);} for(int i=0;i<10;i++){ mouse_event(1,1,0,0,UIntPtr.Zero); Thread.Sleep(60); mouse_event(1,-1,0,0,UIntPtr.Zero); Thread.Sleep(60);} Thread.Sleep(500); mouse_event(4,0,0,0,UIntPtr.Zero);});
     t.Start();
     var d=new DataObject(); var sc=new System.Collections.Specialized.StringCollection(); sc.Add(path); d.SetFileDropList(sc);
     var r=f.DoDragDrop(d, DragDropEffects.Copy|DragDropEffects.Move|DragDropEffects.Link);
     t.Join(); f.Close(); return r.ToString();
  }
}
'@
$log = Join-Path $PWD 'probe.log'
$env:PROBE_LOG = $log
"screen: " + [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
"--- control drag into a WinForms target"
$ctl = "$PWD\control.png"
$b = New-Object System.Drawing.Bitmap 32,32; $b.Save($ctl, [System.Drawing.Imaging.ImageFormat]::Png); $b.Dispose()
"control=" + [Drv]::ControlDrag($ctl)
$p = Start-Process -FilePath $args[0] -PassThru
Start-Sleep 25
$p.Refresh()
$h = $p.MainWindowHandle
"hwnd $h"
$r = New-Object Drv+RECT
[void][Drv]::GetWindowRect($h, [ref]$r)
"rect $($r.L) $($r.T) $($r.R) $($r.B)"
[void][Drv]::SetForegroundWindow($h)
Start-Sleep 1
[Drv]::Shot("$PWD\shot0.png")
# The message box is the top 80 px of the client area.
$tx = [int](($r.L + $r.R) / 2); $ty = $r.T + 70
"--- paste 1: bitmap only"
[Drv]::SetImage()
[Drv]::Click($tx, $ty); Start-Sleep 1; [Drv]::CtrlV(); Start-Sleep 3
"--- paste 2: bitmap + PNG"
[Drv]::SetImageWithPng()
[Drv]::Click($tx, $ty); Start-Sleep 1; [Drv]::CtrlV(); Start-Sleep 3
"--- paste 3: copied file"
$png = "$PWD\drag-me.png"
$b = New-Object System.Drawing.Bitmap 32,32; $b.Save($png, [System.Drawing.Imaging.ImageFormat]::Png); $b.Dispose()
$sc = New-Object System.Collections.Specialized.StringCollection; [void]$sc.Add($png)
[System.Windows.Forms.Clipboard]::SetFileDropList($sc)
[Drv]::Click($tx, $ty); Start-Sleep 1; [Drv]::CtrlV(); Start-Sleep 3
[Drv]::Shot("$PWD\shot1.png")
"--- drag"
$dx = [int](($r.L + $r.R) / 2); $dy = [int](($r.T + $r.B) / 2) + 80
$res = [Drv]::Drag($png, 50, $r.B - 40, $dx, $dy)
"dodragdrop=$res"
Start-Sleep 2
$res = [Drv]::Drag($png, 50, $r.B - 40, $dx - 100, $dy + 50)
"dodragdrop2=$res"
Start-Sleep 3
[Drv]::Shot("$PWD\shot2.png")
"--- again with the debounced overlay"
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
Start-Sleep 2
"=== run 2 (PROBE_DEBOUNCE)" | Add-Content $log
$env:PROBE_DEBOUNCE = "1"
$p = Start-Process -FilePath $args[0] -PassThru
Start-Sleep 20
$p.Refresh(); $h = $p.MainWindowHandle
[void][Drv]::SetForegroundWindow($h); Start-Sleep 1
$res = [Drv]::Drag($png, 50, $r.B - 40, $dx, $dy)
"dodragdrop3=$res"
Start-Sleep 3
"--- probe.log"
Get-Content $log
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
