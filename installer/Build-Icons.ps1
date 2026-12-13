#Requires -Version 5.1
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Collections.Generic;

public static class DesktopIconArt {
    static GraphicsPath Tile(float x,float y,float width,float height,float r) {
        var p=new GraphicsPath();
        p.AddArc(x,y,r,r,180,90);
        p.AddArc(x+width-r,y,r,r,270,90);
        p.AddArc(x+width-r,y+height-r,r,r,0,90);
        p.AddArc(x,y+height-r,r,r,90,90);
        p.CloseFigure();
        return p;
    }

    static void Stroke(Graphics g,Color color,float width,Action<Pen> draw) {
        using(var p=new Pen(color,width)){
            p.StartCap=p.EndCap=LineCap.Round;
            p.LineJoin=LineJoin.Round;
            draw(p);
        }
    }

    static Color ColorOf(string value) { return ColorTranslator.FromHtml(value); }

    static void Shield(Graphics g,Color fill,Color tick,float x,float y,float s) {
        var state=g.Save();
        g.TranslateTransform(x,y);
        g.ScaleTransform(s,s);
        using(var brush=new SolidBrush(fill))
            g.FillPolygon(brush,new[]{new PointF(0,5),new PointF(23,0),new PointF(46,5),new PointF(44,26),new PointF(36,39),new PointF(23,47),new PointF(10,39),new PointF(2,26)});
        Stroke(g,tick,5,pen=>g.DrawLines(pen,new[]{new PointF(13,23),new PointF(20,30),new PointF(33,16)}));
        g.Restore(state);
    }

    static byte[] Render(int size,bool browser) {
        using(var bitmap=new Bitmap(size,size,PixelFormat.Format32bppArgb))
        using(var gfx=Graphics.FromImage(bitmap)){
            gfx.Clear(Color.Transparent);
            gfx.SmoothingMode=SmoothingMode.AntiAlias;
            gfx.PixelOffsetMode=PixelOffsetMode.HighQuality;
            gfx.ScaleTransform(size/128f,size/128f);
            using(var tile=Tile(4,4,120,120,34))
            using(var fill=new SolidBrush(ColorOf(browser ? "#18314B" : "#FAF5EC")))
            using(var outline=new Pen(ColorOf(browser ? "#345873" : "#E2C5B0"),4)){
                gfx.FillPath(fill,tile);
                gfx.DrawPath(outline,tile);
            }
            if(browser){
                Color mint=ColorOf("#93E9D8");
                using(var panel=Tile(24,27,80,64,14)){
                    Stroke(gfx,mint,6,pen=>gfx.DrawPath(pen,panel));
                    Stroke(gfx,mint,5,pen=>gfx.DrawLine(pen,25,47,102,47));
                }
                using(var dot=new SolidBrush(mint)) gfx.FillEllipse(dot,35,34,6,6);
                Shield(gfx,ColorOf("#97F3D9"),ColorOf("#103044"),77,71,0.89f);
            } else {
                var orange=ColorOf("#C54E2E");
                float[] ends={35,29,34,26,36,30,35,27,34,27,36,29};
                for(int i=0;i<ends.Length;i++){
                    double a=(i*30-12)*Math.PI/180;
                    float z=ends[i];
                    Stroke(gfx,orange,i%3==0?8f:6f,pen=>gfx.DrawLine(pen,60+(float)Math.Cos(a)*7,60+(float)Math.Sin(a)*7,60+(float)Math.Cos(a)*z,60+(float)Math.Sin(a)*z));
                }
                using(var center=new SolidBrush(orange)) gfx.FillEllipse(center,53,53,14,14);
                Shield(gfx,ColorOf("#263C53"),ColorOf("#FFF5EC"),84,83,0.76f);
            }
            using(var bytes=new MemoryStream()){bitmap.Save(bytes,ImageFormat.Png);return bytes.ToArray();}
        }
    }

    public static void Create(string path,bool browser) {
        int[] sizes={16,20,24,32,48,64,128,256};
        var entries=new List<byte[]>();
        foreach(int size in sizes) entries.Add(Render(size,browser));
        using(var stream=new FileStream(path,FileMode.Create,FileAccess.Write,FileShare.None))
        using(var file=new BinaryWriter(stream)){
            file.Write((ushort)0);file.Write((ushort)1);file.Write((ushort)sizes.Length);
            int offset=6+16*sizes.Length;
            for(int i=0;i<sizes.Length;i++){
                byte size=(byte)(sizes[i]==256?0:sizes[i]);
                file.Write(size);file.Write(size);file.Write((byte)0);file.Write((byte)0);
                file.Write((ushort)1);file.Write((ushort)32);
                file.Write(entries[i].Length);file.Write(offset);
                offset+=entries[i].Length;
            }
            foreach(var entry in entries) file.Write(entry);
        }
    }

    public static void Preview(string path,bool browser) { File.WriteAllBytes(path,Render(256,browser)); }
}
'@
$dest=[IO.Path]::GetFullPath($OutputDirectory)
[void][IO.Directory]::CreateDirectory($dest)
[DesktopIconArt]::Create((Join-Path $dest 'ClaudeDesktop.ico'),$false)
[DesktopIconArt]::Create((Join-Path $dest 'ProtectedFirefox.ico'),$true)
[DesktopIconArt]::Preview((Join-Path $dest 'ClaudeDesktop.png'),$false)
[DesktopIconArt]::Preview((Join-Path $dest 'ProtectedFirefox.png'),$true)
