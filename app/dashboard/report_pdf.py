from io import BytesIO
from pathlib import Path
from functools import lru_cache
import os


@lru_cache(maxsize=1)
def register_fonts():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    folders = [Path(os.getenv("WINDIR", "C:/Windows")) / "Fonts",
               Path("/usr/share/fonts/truetype/dejavu"), Path("/System/Library/Fonts/Supplemental")]
    for folder, normal, bold in zip(folders, ["arial.ttf","DejaVuSans.ttf","Arial.ttf"],
                                    ["arialbd.ttf","DejaVuSans-Bold.ttf","Arial Bold.ttf"]):
        if (folder/normal).exists() and (folder/bold).exists():
            for key, name in [("Body",normal), ("Heading",bold)]:
                pdfmetrics.registerFont(TTFont(key, str(folder/name)))
            return
    raise RuntimeError("PDF için Arial veya DejaVu Sans gerekli.")


def render_report(start, end, daily, total, successful, failed, unique_ips, top_ips, top_users):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfbase.pdfmetrics import stringWidth
    register_fonts()
    out = BytesIO()
    pdf = Canvas(out, pagesize=A4)
    pdf.setTitle("AuthShield AI - Giriş raporu")
    navy, teal = "#112D48", "#006D69"

    def label(x, y, text, size=11, color=navy, bold=False, right=False):
        pdf.setFillColor(color)
        pdf.setFont("Heading" if bold else "Body", size)
        (pdf.drawRightString if right else pdf.drawString)(x, y, str(text))

    def page():
        label(40, 794, "AuthShield AI", 13, teal, True)
        label(555, 794, f"Sayfa {pdf.getPageNumber()}", right=True)
        label(40, 754, "Giriş etkinliği raporu", 23, navy, True)
        label(40, 730, f"{start:%d.%m.%Y} – {end:%d.%m.%Y}   (İstanbul saati)")
        label(40, 32, "Kurum içi kullanım", 9, teal)
        return 690

    y = page()
    for x, name, val in zip([40,175,300,425],["Toplam giriş","Başarılı","Başarısız","Benzersiz IP"],
                             [total,successful,failed,unique_ips]):
        label(x,y,name)
        label(x,y-26,val,18,teal,True)
    y-=65
    sections=[("Günlük girişler",["Başarılı","Başarısız","Toplam"],
               [(f"{d:%d.%m.%Y}",a,b,a+b) for d,a,b in daily]),
              ("En çok hata görülen IP adresleri",["Başarısız giriş"],top_ips),
              ("En çok hedef alınan kullanıcılar",["Başarısız giriş"],top_users)]
    for title, headers, rows in sections:
        for i,row in enumerate(rows or [("Kayıt yok","—")]):
            new_page = y < (120 if not i else 66)
            if new_page:
                pdf.showPage()
                y=page()
            if not i or new_page:
                label(40,y,title,13,teal,True)
                for j,h in enumerate(reversed(headers)):
                    label(555-100*j,y,h,10,navy,True,True)
                y-=28
            name=" ".join(str(row[0]).split())
            if stringWidth(name,'Body',11)>365:
                while stringWidth(name,'Body',11)>350:
                    name=name[:-1]
                name+='…'
            if i%2==0:
                pdf.setFillColor("#EDF4F8")
                pdf.rect(36,y-6,525,22,stroke=0,fill=1)
            label(40,y,name)
            for j,v in enumerate(reversed(row[1:])):
                label(555-100*j,y,v,right=True)
            y-=23
        y-=24
    pdf.save()
    return out.getvalue()
