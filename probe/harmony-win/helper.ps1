# OS input for drive.py: front <pid> | paste-image | drag <path> <sx> <sy> <tx> <ty>
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Threading;
using System.Windows.Forms; using System.Drawing; using System.Drawing.Imaging;
public static class Drv {
  [DllImport("user32.dll")] static extern bool SetCursorPos(int x,int y);
  [DllImport("user32.dll")] static extern void mouse_event(uint f,int dx,int dy,uint d,UIntPtr e);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  public static void CtrlV(){ keybd_event(0x11,0,0,UIntPtr.Zero); keybd_event(0x56,0,0,UIntPtr.Zero); Thread.Sleep(30); keybd_event(0x56,0,2,UIntPtr.Zero); keybd_event(0x11,0,2,UIntPtr.Zero);}
  public static void SetImageWithPng(){
    var b=new Bitmap(64,48); using(var g=Graphics.FromImage(b)) g.Clear(Color.Red);
    var d=new DataObject(); d.SetImage(b);
    var ms=new MemoryStream(); b.Save(ms, ImageFormat.Png); d.SetData("PNG", false, ms);
    Clipboard.SetDataObject(d, true);
  }
  public static string Drag(string path,int sx,int sy,int tx,int ty){
     var f=new Form(); f.StartPosition=FormStartPosition.Manual; f.Location=new Point(sx-40,sy-40); f.Size=new Size(80,80); f.TopMost=true; f.Show(); Application.DoEvents();
     SetCursorPos(sx,sy); Thread.Sleep(100); mouse_event(2,0,0,0,UIntPtr.Zero);
     for(int i=0;i<10;i++){ Thread.Sleep(30); Application.DoEvents(); }
     var t=new Thread(()=>{ Thread.Sleep(600); for(int i=1;i<=40;i++){ SetCursorPos(sx+(tx-sx)*i/40, sy+(ty-sy)*i/40); mouse_event(1,0,0,0,UIntPtr.Zero); Thread.Sleep(40);} for(int i=0;i<10;i++){ mouse_event(1,1,0,0,UIntPtr.Zero); Thread.Sleep(60); mouse_event(1,-1,0,0,UIntPtr.Zero); Thread.Sleep(60);} Thread.Sleep(500); mouse_event(4,0,0,0,UIntPtr.Zero);});
     t.Start();
     var d=new DataObject(); var sc=new System.Collections.Specialized.StringCollection(); sc.Add(path); d.SetFileDropList(sc);
     var r=f.DoDragDrop(d, DragDropEffects.Copy|DragDropEffects.Move|DragDropEffects.Link);
     t.Join(); f.Close(); return r.ToString();
  }
}
'@
switch ($args[0]) {
  'front' { $p = Get-Process -Id ([int]$args[1]); [void][Drv]::SetForegroundWindow($p.MainWindowHandle); "front $($p.MainWindowHandle)" }
  'paste-image' { [Drv]::SetImageWithPng(); Start-Sleep -Milliseconds 300; [Drv]::CtrlV(); 'pasted' }
  'drag' { 'drag=' + [Drv]::Drag($args[1], [int]$args[2], [int]$args[3], [int]$args[4], [int]$args[5]) }
}
