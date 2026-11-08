from pathlib import Path
from functools import lru_cache
import argparse
import importlib.util
import math
import re
import subprocess
import wave
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / 'v2'
SPEC = importlib.util.spec_from_file_location('roteiro', SOURCE / 'produzir.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
W, H, FPS = 1280, 720, 24
BG, WHITE, MUTED = '#11151c', '#f0eee9', '#8e9aa9'
BLUE, MINT, GOLD, RED = '#7eb6ff', '#8de1c1', '#ffca80', '#ff8998'

def clamp(v):
    return max(0.0, min(1.0, v))

def smooth(v):
    v = clamp(v)
    return v*v*(3-2*v)

def tween(a,b,p):
    return a+(b-a)*smooth(p)

@lru_cache(maxsize=512)
def font(size, mono=False):
    return ImageFont.truetype('/usr/share/fonts/TTF/DejaVuSansMono.ttf' if mono else '/usr/share/fonts/TTF/DejaVuSans.ttf', max(9, int(size)))

def text(d,x,y,s,c=WHITE,size=26,anchor='mm',mono=False):
    d.text((x,y),s,fill=c,font=font(size,mono),anchor=anchor)

def line(d,a,b,c=MUTED,width=2):
    d.line((a,b),fill=c,width=width)

def arrow(d,a,b,c=MUTED,width=2):
    line(d,a,b,c,width)
    theta=math.atan2(b[1]-a[1],b[0]-a[0])
    d.polygon([b,(b[0]-12*math.cos(theta-.4),b[1]-12*math.sin(theta-.4)),(b[0]-12*math.cos(theta+.4),b[1]-12*math.sin(theta+.4))],fill=c)

def surface(d,x,y,w,h,c=BLUE):
    d.rounded_rectangle((x,y,x+w,y+h),radius=7,fill='#19212c',outline=c,width=2)

def bytestrip(d,x,y,n=12,c=BLUE,p=1,width=50,height=54,offset=0,masked=False):
    for j in range(n):
        q=clamp(p*n-j)
        yy=y+(1-smooth(q))*70
        if q<=0:
            continue
        surface(d,x+j*(width+5),yy,width,height,c)
        value=(j*37+19+offset)%256
        text(d,x+j*(width+5)+width/2,yy+height/2,f'{value^173 if masked else value:02x}',c,19,mono=True)

def key(d,x,y,c=GOLD,s=1):
    d.ellipse((x-24*s,y-24*s,x+24*s,y+24*s),outline=c,width=max(2,int(5*s)))
    line(d,(x+24*s,y),(x+113*s,y),c,max(2,int(5*s)))
    for dx in [76,108]:
        line(d,(x+dx*s,y),(x+dx*s,y+21*s),c,max(2,int(5*s)))

def file(d,x,y,w=230,h=300,c=BLUE,name='aplicativo',fill=1):
    surface(d,x,y,w,h,c)
    text(d,x+w/2,y+36,name,c,23)
    for j in range(7):
        frac=clamp(fill*7-j)
        line(d,(x+25,y+80+j*27),(x+25+(w-50)*frac,y+80+j*27),c,3)

def chip(d,x,y,title,c=WHITE,r=58):
    d.ellipse((x-r,y-r,x+r,y+r),fill=BG,outline=c,width=3)
    text(d,x,y,title,c,23)

def flying(d,start,end,p,c=BLUE,value='ab',bend=0):
    p=smooth(p)
    x=start[0]+(end[0]-start[0])*p
    y=start[1]+(end[1]-start[1])*p+math.sin(p*math.pi)*bend
    surface(d,x-24,y-22,48,44,c)
    text(d,x,y,value,c,18,mono=True)

def label(d,s):
    text(d,640,626,s,WHITE,29)

def assembled(d,x=90,y=275,scale=1,seal=0,fill=1):
    specs=[(130,'ELF',WHITE),(390,'aplicativo',BLUE),(180,'bootstrap',MINT),(380,'estágio + dados',GOLD)]
    xx=x
    for index,(ww,title,c) in enumerate(specs):
        w=ww*scale;h=160*scale
        surface(d,xx,y,w,h,c)
        text(d,xx+w/2,y+32*scale,title,c,21*scale)
        for row in range(3):
            for j in range(max(2,int(ww/29))):
                val=(j*37+row*19+index*21)%256
                cell=(row*int(ww/29)+j)/(3*max(1,int(ww/29)))
                masked=index==3 and cell<seal
                text(d,xx+17*scale+j*28*scale,y+(73+row*28)*scale,f'{val^173 if masked else val:02x}',GOLD if masked else MUTED,13*scale,mono=True)
        xx+=w
    return xx

def hexfield(d,p,c=BLUE,x=150,y=200,rows=5,cols=18):
    for r in range(rows):
        for j in range(cols):
            k=r*cols+j
            q=clamp(p*(rows*cols+12)-k)
            if q>0:
                xx=x+j*55
                yy=y+r*62+(1-smooth(q))*100
                text(d,xx,yy,f'{(k*71+23)%256:02x}',c,24,mono=True)

def shot(i,s,p,d):
    if i==0:
        if s==0:
            file(d,tween(520,180,p),190,260,310,BLUE,'aplicativo ELF')
            file(d,tween(1300,790,p),tween(80,190,p),260,310,GOLD,'proteção',p)
            arrow(d,(500,350),(740,350),GOLD)
            label(d,'O ELFheim acrescenta novas camadas ao arquivo')
        else:
            names=['chaves','licença','assembly','injeção','arquivo']
            for j,n in enumerate(names):
                x=160+j*240
                yy=tween(410,300,clamp(p*5-j))
                chip(d,x,yy,str(j+1),[GOLD,GOLD,MINT,MINT,BLUE][j],38)
                text(d,x,yy+80,n,WHITE,25)
                if j<4:
                    arrow(d,(x+45,yy),(x+190,yy),MUTED)
            label(d,'Da geração das chaves ao arquivo pronto')
    elif i==1:
        if s==0:
            chip(d,640,300,'RSA',WHITE,86)
            for j,c in enumerate([RED,MINT]):
                angle=j*math.pi
                x=640+math.cos(angle)*tween(0,310,p)
                y=300+tween(0,140,p)
                key(d,x-40,y,c)
            text(d,640,150,'OpenSSL',WHITE,34,mono=True)
            label(d,'RSA-2048 → chave privada + chave pública')
        else:
            file(d,85,250,250,270,RED,'emissor')
            file(d,945,250,250,270,MINT,'proteção')
            key(d,tween(545,145,p),tween(190,390,p),RED)
            key(d,tween(670,1000,p),tween(190,390,p),MINT)
            text(d,290,170,'privada',RED,32)
            text(d,990,170,'pública',MINT,32)
            label(d,'O par é gerado externamente com OpenSSL')
    elif i==2:
        if s==0:
            names=['ELFH','v1','usuário','produto','emissão','validade']
            for j,n in enumerate(names):
                q=clamp(p*7-j)
                x=tween(90+j*185,90+j*185,q)
                yy=tween(175+(j%2)*180,300,q)
                surface(d,x,yy,170,90,BLUE)
                text(d,x+85,yy+45,n,BLUE,22)
            line(d,(90,440),(1190,440),BLUE,3)
            text(d,640,480,f'{min(34,int(p*36))} / 34 bytes',BLUE,32,mono=True)
            label(d,'Os campos se tornam um único registro')
        elif s==1:
            bytestrip(d,95,275,6,BLUE,1,65,66)
            chip(d,760,310,'RSA',RED,65)
            key(d,700,170,RED)
            for j in range(6):
                q=clamp(p*1.6-j*.11)
                flying(d,(130+j*70,308),(760,310),q,BLUE,f'{j*31:02x}',-80)
            bytestrip(d,930,280,4,GOLD,clamp((p-.35)*1.55),48,60,93)
            label(d,'A privada assina os 34 bytes → assinatura de 256 bytes')
        else:
            y=tween(220,300,p)
            bytestrip(d,160,y,6,BLUE,1,55,60)
            bytestrip(d,tween(800,520,p),y,10,GOLD,1,50,60,78)
            if p>.35:
                d.rectangle((130,390,1170,485),fill=BG)
                token='RUxGSAEAewAAAAAAAAAHAAAA...'
                text(d,640,440,token[:int(clamp((p-.35)/.65)*len(token))],MINT,35,mono=True)
                arrow(d,(640,365),(640,399),MINT)
            label(d,'290 bytes → texto Base64 → license.txt')
    elif i==3:
        if s==0:
            for j,(n,c) in enumerate([('ELF',BLUE),('licença',GOLD),('pública',MINT)]):
                file(d,tween(130+j*390,490,p),tween(200,250,p),230,270,c,n)
            text(d,640,160,'./elfheim protect',WHITE,34,mono=True)
            label(d,'Três entradas convergem para o protetor')
        elif s==1:
            names=['ELF','assinatura','datas']
            for j,n in enumerate(names):
                x=250+j*390
                chip(d,x,305,n,MINT if p>(j+1)/3 else MUTED,80)
                if j<2:
                    arrow(d,(x+90,305),(x+295,305))
                if p>(j+.5)/3:
                    text(d,x,440,'✓',MINT,55)
            flying(d,(100,305),(1170,305),p,BLUE,'ELF',-120)
            label(d,'As verificações precisam passar para a construção avançar')
        else:
            d.arc((450,150,830,530),0,360,fill=MUTED,width=4)
            for j in range(12):
                a=j*math.pi/6
                line(d,(640+165*math.sin(a),340-165*math.cos(a)),(640+181*math.sin(a),340-181*math.cos(a)),MUTED,3)
            line(d,(640,340),(640+125*math.sin(p*2),340-125*math.cos(p*2)),MUTED,4)
            line(d,(440,tween(160,520,p)),(840,tween(160,520,p)),RED,5)
            label(d,'Aqui, a validade ainda não é comparada ao relógio')
    elif i==4:
        if s==0:
            code=['entry.S','authenticate.S','runtime.S','antidebug.S']
            for j,n in enumerate(code):
                yy=200+j*80
                x=tween(-300,140,clamp(p*1.4-j*.10))
                text(d,x,yy,n,MINT,29,'lm',True)
                q=clamp((p-.25)*2-j*.12)
                line(d,(x+350,yy),(x+350+500*q,yy),MUTED,2)
                text(d,1020,yy,'x86-64',MUTED,20,mono=True)
            label(d,'As rotinas injetadas são escritas em assembly')
        elif s==1:
            chip(d,640,320,'as + ld',WHITE,80)
            for j in range(16):
                q=clamp(p*1.7-j*.045)
                flying(d,(100,170+(j%6)*63),(1120,210+(j%5)*63),q,MINT,f'{j*13:02x}',-50)
            text(d,180,120,'.S',MINT,35,mono=True)
            text(d,1070,120,'stub.bin',GOLD,35,mono=True)
            label(d,'O build do CLI transforma assembly em bytes')
        else:
            file(d,100,190,310,330,MINT,'CLI ELFheim')
            file(d,850,190,310,330,GOLD,'imagem em montagem',p)
            for j in range(12):
                flying(d,(290,260+(j%6)*33),(950,260+(j%6)*33),clamp(p*1.6-j*.06),GOLD,f'{j*17:02x}')
            label(d,'protect copia o STUB já incorporado ao CLI')
    elif i==5:
        if s<2:
            c=MINT if s==0 else GOLD
            names=['entrada','autenticação','SHA / RSA / cifra'] if s==0 else ['validador','monitor / anti-tamper','anti-debug']
            for j,n in enumerate(names):
                q=clamp(p*1.8-j*.2)
                xx=tween(150+j*360,310,q)
                yy=tween(210+j*75,210+j*90,q)
                width=tween(300,660,q)
                surface(d,xx,yy,width,70,c)
                text(d,xx+width/2,yy+35,n,c,25)
            text(d,640,135,'BOOTSTRAP' if s==0 else 'SEGUNDO ESTÁGIO',c,34)
            label(d,'Preparando o primeiro bloco' if s==0 else 'Acrescentando as verificações periódicas')
        else:
            gap=tween(150,0,p)
            surface(d,220,240,350,210,MINT)
            surface(d,570+gap,240,490,210,GOLD)
            text(d,395,330,'bootstrap',MINT,32)
            text(d,815+gap,330,'segundo estágio',GOLD,30)
            text(d,640,520,'bytes de rotinas → pacote para injeção',WHITE,28)
            label(d,'Estamos montando o arquivo, antes de qualquer execução')
    elif i==6:
        if s==0:
            for j in range(32):
                q=clamp(p*1.7-j*.023)
                xx=tween(640,125+(j%16)*65,q)
                yy=tween(180,270+(j//16)*75,q)
                text(d,xx,yy,f'{(j*73+13)%256:02x}',BLUE,26,mono=True)
            key(d,tween(640,420,p),480,GOLD)
            key(d,tween(640,830,p),480,RED)
            label(d,'x1: 32 bytes aleatórios + outro par RSA')
        elif s==1:
            text(d,270,170,'licença',MINT,34)
            text(d,950,170,'integridade',GOLD,34)
            key(d,210,280,MINT,1.3)
            key(d,890,280,GOLD,1.3)
            key(d,tween(890,890,p),tween(410,540,p),RED)
            for j in range(10):
                flying(d,(920,410),(1080+j*13,540+j*9),clamp((p-.45)*2-j*.025),RED,'·',-30)
            line(d,(790,500),(1130,500),RED,3)
            text(d,950,550,'privada temporária: fora da saída',RED,21)
            label(d,'O par de integridade é diferente do par do emissor')
        else:
            file(d,860,170,290,370,GOLD,'imagem',p)
            for j,(n,c) in enumerate([('licença',GOLD),('regiões de código',BLUE)]):
                x=tween(100,890,clamp(p*1.5-j*.25))
                y=tween(240+j*180,300+j*100,clamp(p*1.5-j*.25))
                surface(d,x,y,230,65,c)
                text(d,x+115,y+32,n,c,22)
            label(d,'A imagem recebe a licença e os descritores')
    elif i==7:
        if s==0:
            stage=p*3
            for r,c in enumerate([MINT,GOLD]):
                for j in range(12):
                    dest=(j*5+3)%12
                    xx=tween(120+j*88,120+dest*88,clamp(stage-1))
                    yy=250+r*150+math.sin(smooth(clamp(stage-1))*math.pi)*((j%3)-1)*90
                    gap=tween(0,7,stage)
                    surface(d,xx+gap,yy,88-gap*2,78,c)
                    val=j if stage<2 else j^173
                    text(d,xx+44,yy+39,f'{val:02x}',c,24,mono=True)
            label(d,['Fragmentar as duas chaves públicas','Embaralhar os fragmentos','Aplicar a máscara com x1'][min(2,int(stage))])
        elif s==1:
            for j in range(6):
                yy=190+j*54
                text(d,160,yy,f'{j:02d}',MUTED,23,mono=True)
                end=tween(240,970,clamp(p*1.5-j*.09))
                line(d,(240,yy),(end,yy),MUTED,2)
                surface(d,end,yy-18,150,36,GOLD)
                text(d,end+75,yy,f'offset {j*73:03d}',GOLD,17,mono=True)
            label(d,'Tabelas codificadas guardam o mapa dos fragmentos')
        else:
            source='/proc/self/exe   status   TracerPid:'
            for j,char in enumerate(source):
                q=clamp(p*1.4-j*.012)
                x=160+j*29
                text(d,x,tween(240,420,q),f'{ord(char)^91:02x}' if q>.5 else char,GOLD if q>.5 else WHITE,19,mono=True)
            label(d,'Strings mascaradas → bytes menos reconhecíveis')
    elif i==8:
        if s==0:
            assembled(d,90,300,1)
            dx=tween(800,0,p)
            d.rectangle((610,290,1279,470),fill=BG)
            surface(d,610+dx,300,560,160,GOLD)
            text(d,890+dx,375,'imagem de proteção',GOLD,30)
            for j in range(12):
                xx=90+j*100
                line(d,(xx,490),(xx,515),MUTED,2)
            label(d,'Anexar a imagem no próximo limite de página')
        elif s==1:
            assembled(d,90,340,.99)
            text(d,250,190,'program header',WHITE,28)
            old='PT_NOTE';new='PT_LOAD'
            yy=tween(260,220,p)
            text(d,700,yy,old if p<.5 else new,GOLD,40,mono=True)
            text(d,1030,yy,'R · X',MINT,32,mono=True)
            arrow(d,(700,yy+35),(950,340),GOLD)
            label(d,'O novo segmento passa a ser carregável')
        else:
            assembled(d,90,320,1)
            endx=tween(400,700,p)
            arrow(d,(145,320),(endx,260),MINT,3)
            text(d,(145+endx)/2,200,'e_entry',MINT,30,mono=True)
            flying(d,(145,370),(730,435),p,BLUE,'old',120)
            label(d,'Redirecionar a entrada e guardar o endereço original')
    elif i==9:
        if s==0:
            assembled(d,90,220,.99)
            x=tween(90,1170,p)
            d.rectangle((x-10,210,x+10,395),fill='#90dfc0')
            for j in range(10):
                flying(d,(130+j*104,340),(640,510),clamp(p*1.6-j*.06),BLUE,f'{j*19:02x}',40)
            chip(d,640,510,'SHA',MINT,55)
            label(d,'Calcular a referência esperada antes da cifra externa')
        elif s==1:
            sources=[('x1',BLUE),('código original',BLUE),('imagem',GOLD)]
            for j,(n,c) in enumerate(sources):
                yy=210+j*135
                text(d,230,yy,n,c,27)
                flying(d,(350,yy),(700,335),clamp(p*1.5-j*.13),c,f'{j*73:02x}',-60)
            chip(d,730,335,'SHA',MINT,65)
            key(d,920,200,RED)
            bytestrip(d,900,315,4,GOLD,clamp((p-.4)*1.6),55,60)
            label(d,'O hash é assinado pela chave temporária de integridade')
        else:
            for row,c in enumerate([GOLD,MINT]):
                text(d,200,260+row*140,'disco' if row==0 else 'memória',c,27)
                for j in range(12):
                    q=clamp(p*12-j)
                    yy=230+row*140
                    surface(d,350+j*64,yy,56,65,c)
                    text(d,378+j*64,yy+32,'00' if q>.5 else '??',c,22,mono=True)
                    line(d,(350+j*64,yy-15),(406+j*64,yy-15),MINT if q>.5 else BG,4)
            cursor=350+min(767,768*p)
            line(d,(cursor,200),(cursor,465),WHITE,3)
            label(d,'Zerar os slots durante o hash evita circularidade')
    elif i==10:
        if s==0:
            text(d,220,210,'x1',BLUE,42,mono=True)
            text(d,220,410,'SHA-256(prefixo)',BLUE,28,mono=True)
            chip(d,720,310,'SHA',MINT,75)
            for j in range(8):
                flying(d,(330,210 if j%2 else 410),(720,310),clamp(p*1.5-j*.07),BLUE,f'{j*31:02x}',-40)
            key(d,tween(720,1030,clamp((p-.4)*1.7)),310,GOLD)
            label(d,'Derivar K a partir de x1 e do prefixo do arquivo')
        elif s==1:
            for row,(title,c) in enumerate([('bytes originais',WHITE),('fluxo SHA-256',MINT),('bytes cifrados',GOLD)]):
                yy=180+row*150
                text(d,205,yy+27,title,c,22)
                for j in range(12):
                    xx=380+j*64
                    value=(j*37+19)%256
                    mask=(j*61+73)%256
                    result=value^mask if row==2 else (mask if row==1 else value)
                    q=clamp(p*1.5-j*.035)
                    if row<2 or q>.1:
                        surface(d,xx,yy,56,58,c)
                        text(d,xx+28,yy+29,f'{result:02x}',c,21,mono=True)
                    if row<2:
                        flying(d,(xx+28,yy+58),(xx+28,480),q,c,'⊕' if row==1 else f'{value:02x}')
            label(d,'XOR combina cada bloco com o fluxo derivado de K')
        else:
            assembled(d,90,270,1,seal=p)
            x=tween(790,1170,p)
            line(d,(x,235),(x,460),GOLD,4)
            text(d,360,510,'original em claro',BLUE,28)
            text(d,700,540,'bootstrap em claro',MINT,23)
            text(d,1000,510,'cifra',GOLD,28)
            label(d,'A transformação fica restrita ao segundo estágio e dados')
    elif i==11:
        if s==0:
            assembled(d,90,210,.99,1)
            x=tween(90,1170,p)
            line(d,(x,195),(x,390),MINT,5)
            chip(d,640,510,'SHA',MINT,55)
            for j in range(12):
                flying(d,(130+j*90,340),(640,510),clamp(p*1.7-j*.06),GOLD,f'{j*19:02x}')
            label(d,'A referência de disco inclui o arquivo já cifrado')
        elif s==1:
            assembled(d,90,270,1,1)
            for j,c in enumerate([GOLD,MINT]):
                start=(420+j*440,160)
                end=(680+j*70,395)
                for k in range(4):
                    flying(d,(start[0]+k*35,start[1]),end,clamp(p*1.5-j*.25-k*.07),c,f'{k*47:02x}',80)
                text(d,start[0]+50,105,'disco' if j==0 else 'memória',c,26)
            label(d,'Gravar as duas assinaturas nos slots reservados')
        else:
            for j,(title,c) in enumerate([('memória',MINT),('disco',GOLD)]):
                x=300+j*680
                file(d,x-130,230,260,280,c,title)
                text(d,x,550,'antes da cifra' if j==0 else 'depois da cifra',c,26)
            flying(d,(460,365),(820,365),p,GOLD,'XOR',-90)
            label(d,'Duas referências para duas representações dos bytes')
    else:
        if s==0:
            zoom=tween(1,.65,p)
            xx=tween(90,290,p)
            yy=tween(270,325,p)
            assembled(d,xx,yy,zoom,1)
            text(d,640,tween(200,230,p),'aplicativo-protegido',WHITE,35,mono=True)
            d.arc((180,170,1100,570),180,180+180*p,fill=MINT,width=3)
            label(d,'Gravar a nova saída como executável')
        elif s==1:
            for j,(n,c) in enumerate([('licença',GOLD),('integridade',MINT),('ofuscação',BLUE)]):
                x=220+j*420
                chip(d,x,320,n,c,100)
                for k in range(6):
                    a=(p*1.2+k/6)*2*math.pi
                    xx=x+130*math.cos(a);yy=320+130*math.sin(a)
                    text(d,xx,yy,f'{(j*31+k*17)%256:02x}',c,14,mono=True)
            label(d,'A saída reúne autorização, referências e proteção dos bytes')
        else:
            file(d,tween(150,495,p),tween(210,170,p),290,340,MINT,'ELF protegido',1)
            end=smooth(clamp((p-.35)/.65))
            text(d,640,560,'Construção concluída',MINT,int(24+12*end))
            label(d,'O vídeo termina na geração do arquivo')

def durations():
    result=[]
    for i in range(len(MODULE.SCRIPT)):
        with wave.open(str(SOURCE/f'voz-{i:02d}.wav')) as f:
            result.append(math.ceil(f.getnframes()/f.getframerate()*FPS)/FPS)
    return result

def toseconds(value):
    h,m,s=re.split('[:,]',value)[:3]
    ms=value.rsplit(',',1)[1]
    return int(h)*3600+int(m)*60+int(s)+int(ms)/1000

def cues():
    entries=[]
    for block in (SOURCE/'legendas.srt').read_text().strip().split('\n\n'):
        times=block.splitlines()[1].split(' --> ')
        entries.append(tuple(toseconds(t) for t in times))
    result=[];cursor=0;offset=0
    for i,duration in enumerate(durations()):
        count=len(MODULE.SCRIPT[i][1])
        spans=entries[cursor:cursor+count]
        result.append([(max(0,a-offset),b-offset) for a,b in spans])
        cursor+=count;offset+=duration
    return result

DURATIONS=durations()
CUES=cues()

def frame(i,t):
    im=Image.new('RGB',(W,H),BG)
    d=ImageDraw.Draw(im)
    for x in range(40,W,80):
        for y in range(50,H-60,80):
            d.ellipse((x,y,x+1,y+1),fill='#27303b')
    spans=CUES[i]
    which=0
    for index,(a,b) in enumerate(spans):
        if t>=a-.12:
            which=index
    a,b=spans[which]
    nextstart=spans[which+1][0] if which+1<len(spans) else DURATIONS[i]
    p=clamp((t-max(0,a-.12))/max(.1,nextstart-max(0,a-.12)))
    shot(i,which,p,d)
    text(d,45,38,'ELFheim',WHITE,22,'lm',True)
    text(d,1235,38,'construindo o arquivo',MUTED,17,'rm')
    total=sum(DURATIONS)
    overall=(sum(DURATIONS[:i])+t)/total
    line(d,(45,682),(1235,682),'#293440',2)
    line(d,(45,682),(45+1190*overall,682),MINT,3)
    return im

def render(i):
    dest=ROOT/f'parte-{i:02d}.mp4'
    args=['ffmpeg','-y','-v','error','-f','rawvideo','-pix_fmt','rgb24','-s',f'{W}x{H}','-r',str(FPS),'-i','pipe:0','-i',str(SOURCE/f'voz-{i:02d}.wav'),'-af','apad','-t',str(DURATIONS[i]),'-c:v','libx264','-preset','veryfast','-crf','20','-pix_fmt','yuv420p','-c:a','aac','-b:a','128k',str(dest)]
    process=subprocess.Popen(args,stdin=subprocess.PIPE)
    for n in range(round(DURATIONS[i]*FPS)):
        process.stdin.write(frame(i,n/FPS).tobytes())
    process.stdin.close()
    if process.wait():
        raise RuntimeError('Falha ao renderizar')
    print(f'{i+1}/13: {MODULE.SCRIPT[i][0]}',flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--preview',action='store_true')
    parser.add_argument('--scenes')
    parser.add_argument('--join',action='store_true')
    args=parser.parse_args()
    if args.preview:
        for i in range(13):
            for j,(a,b) in enumerate(CUES[i]):
                for k,p in enumerate([.1,.5,.9]):
                    t=a+(b-a)*p
                    frame(i,t).save(ROOT/f'quadro-{i:02d}-{j}-{k}.png')
        print('Quadros de início, meio e fim gerados.',flush=True)
        return
    selected=[int(s) for s in args.scenes.split(',')] if args.scenes else range(13)
    for i in selected:
        render(i)
    if len(selected)<13 and not args.join:
        return
    parts='\n'.join(f"file 'parte-{i:02d}.mp4'" for i in range(13))
    (ROOT/'partes.txt').write_text(parts)
    subprocess.run(['ffmpeg','-y','-v','error','-f','concat','-safe','0','-i',str(ROOT/'partes.txt'),'-i',str(SOURCE/'legendas.srt'),'-map','0:v','-map','0:a','-map','1:s','-c','copy','-c:s','mov_text','-metadata:s:a:0','language=por','-metadata:s:s:0','language=por','-movflags','+faststart',str(ROOT/'elfheim-fluxo-animado.mp4')],check=True)
    print(f'Vídeo final: {sum(DURATIONS):.1f}s',flush=True)

if __name__=='__main__':
    main()
