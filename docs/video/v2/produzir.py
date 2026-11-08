from pathlib import Path
from functools import lru_cache
import ctypes
import math
import os
import subprocess
import wave
import espeakng_loader
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
W, H, FPS = 1280, 720, 24
BG, FG, DIM = '#101114', '#efefed', '#858891'
BLUE, GREEN, GOLD, RED = '#80b9ff', '#82d7b3', '#efc77d', '#ee8d94'
SCRIPT = [
    ('Um arquivo, novas camadas', [
        'Este é o aplicativo original. O ELFheim acrescenta um pacote de proteção ao arquivo.',
        'Vamos construir esse pacote, das chaves às rotinas injetadas. Sem executar o resultado.'
    ]),
    ('Duas chaves. Papéis diferentes.', [
        'Primeiro, geramos um par de chaves RSA de dois mil e quarenta e oito bits usando OpenSSL.',
        'Neste projeto não existe um comando gen-key. A chave privada fica com o emissor. A pública acompanha a proteção.'
    ]),
    ('Uma licença nasce dos dados', [
        'O comando gen-license organiza usuário, produto e datas em trinta e quatro bytes, com uma identificação e uma versão.',
        'A chave privada assina esses dados. A assinatura tem duzentos e cinquenta e seis bytes.',
        'Juntamos as duas partes e convertemos para Base64. Isso é uma representação em texto, não uma cifra.'
    ]),
    ('A porta de entrada: protect', [
        'Agora entram três coisas: o aplicativo, a licença e a chave pública do emissor.',
        'O protetor confere a estrutura do ELF, a assinatura da licença e a coerência das datas. Se alguma checagem falhar, ele para.',
        'Nesta etapa, ele não compara a validade com o relógio atual.'
    ]),
    ('De assembly para bytes', [
        'As rotinas de segurança são escritas em assembly de sessenta e quatro bits.',
        'Elas são montadas durante a compilação do ELFheim. O CLI já carrega esse pacote de bytes, chamado stub.',
        'Protect copia o pacote. Não precisa compilar as rotinas novamente.'
    ]),
    ('Abrindo o pacote', [
        'Na frente fica o bootstrap: a entrada, a autenticação inicial e as rotinas criptográficas.',
        'Depois vem o segundo estágio, com validador, monitoramento, anti-tamper e detecção de depuradores.',
        'Estamos apenas incorporando essas rotinas ao arquivo. Ainda não há uma thread de monitoramento em execução.'
    ]),
    ('Cada saída ganha material próprio', [
        'O protetor sorteia trinta e dois bytes, chamados xis um, e cria outro par RSA, exclusivo para integridade.',
        'Não confunda esse par com o do emissor da licença. A privada temporária assina a integridade e não é gravada no executável.',
        'A licença e os descritores das regiões de código são anexados ao pacote.'
    ]),
    ('Chaves públicas em pedaços', [
        'As duas chaves públicas são fragmentadas, embaralhadas e mascaradas com xis um.',
        'Tabelas codificadas registram como remontá-las. O cabeçalho recebe offsets e o hash da chave pública de integridade.',
        'Algumas strings também são mascaradas. Isso dificulta a leitura, mas não cria um segredo fora do arquivo.'
    ]),
    ('A injeção acontece aqui', [
        'A imagem pronta é anexada ao final do ELF, respeitando o alinhamento de página.',
        'Um program header muda de PT_NOTE para PT_LOAD, descrevendo o novo segmento como legível e executável.',
        'O endereço de entrada passa a apontar para o bootstrap. O endereço antigo é guardado. O código original não é reescrito.'
    ]),
    ('Primeiro: referência de memória', [
        'Antes da cifra externa, o protetor calcula o hash da representação esperada na memória.',
        'Entram xis um, as regiões executáveis originais e a imagem acrescentada. A chave temporária assina esse hash.',
        'Os espaços das duas assinaturas contam como zeros. Assim, uma assinatura não precisa incluir a si mesma.'
    ]),
    ('Depois: a cifra externa', [
        'Xis um e o hash do prefixo do arquivo derivam a chave da cifra.',
        'Uma sequência gerada com SHA duzentos e cinquenta e seis é combinada por XOR com o segundo estágio e os dados anexados.',
        'Veja o limite: o aplicativo original e o bootstrap continuam em claro. O material para derivar a chave também está no arquivo.'
    ]),
    ('Por último: referência de disco', [
        'Agora o protetor calcula o hash do arquivo já cifrado, novamente com os espaços das assinaturas zerados.',
        'Ele assina essa referência de disco e grava as duas assinaturas nos espaços reservados.',
        'São duas referências: memória antes da cifra externa, e disco depois dela.'
    ]),
    ('Arquivo pronto para distribuir', [
        'O resultado é gravado como um novo executável: código original, bootstrap e uma região cifrada com as rotinas e os dados.',
        'Nenhuma das chaves privadas vai junto. A licença registra a emissão; as assinaturas registram integridade; a ofuscação dificulta a análise.',
        'A construção termina aqui. Não executamos o aplicativo protegido.'
    ]),
]

@lru_cache(None)
def font(size, mono=False):
    return ImageFont.truetype('/usr/share/fonts/TTF/DejaVuSansMono.ttf' if mono else '/usr/share/fonts/TTF/DejaVuSans.ttf', size)

def ease(t):
    t = max(0, min(1, t))
    return t*t*(3-2*t)

def mix(a, b, t):
    return a+(b-a)*ease(t)

def label(d, x, y, text, color=FG, size=26, anchor='mm', mono=False):
    d.text((x, y), text, font=font(size, mono), fill=color, anchor=anchor)

def box(d, x, y, w, h, text='', color=FG, size=24):
    d.rounded_rectangle((x,y,x+w,y+h), radius=8, fill=BG, outline=color, width=2)
    if text:
        label(d,x+w/2,y+h/2,text,color,size)

def arrow(d,a,b,color=DIM):
    d.line([a,b], fill=color, width=2)
    angle=math.atan2(b[1]-a[1],b[0]-a[0])
    d.polygon([b,(b[0]-12*math.cos(angle-.4),b[1]-12*math.sin(angle-.4)),(b[0]-12*math.cos(angle+.4),b[1]-12*math.sin(angle+.4))],fill=color)

def packet(d,a,b,t,color=GREEN):
    arrow(d,a,b)
    p=(t%1)
    x,y=a[0]+(b[0]-a[0])*p,a[1]+(b[1]-a[1])*p
    d.ellipse((x-5,y-5,x+5,y+5),fill=color)

def key(d,x,y,color,scale=1):
    r=19*scale
    d.ellipse((x-r,y-r,x+r,y+r),outline=color,width=4)
    d.line((x+r,y,x+92*scale,y),fill=color,width=4)
    for dx in [65,88]:
        d.line((x+dx*scale,y,x+dx*scale,y+15*scale),fill=color,width=4)

def binary(d,y=280,sealed=False,scan=None):
    blocks=[(90,150,'ELF',FG),(240,410,'Aplicativo',BLUE),(650,180,'Bootstrap',GREEN),(830,360,'Cifrado' if sealed else 'Estágio + dados',GOLD)]
    for x,w,title,color in blocks:
        box(d,x,y,w,170,'',color)
        label(d,x+w/2,y+37,title,color,23)
        for j in range(max(3,w//24)):
            for row in range(3):
                xx=x+14+j*23
                if xx<x+w-12:
                    v=(j*37+row*19+(97 if sealed and x==830 else 0))%256
                    label(d,xx,y+78+row*25,f'{v:02x}',DIM,12,mono=True)
    if scan is not None:
        x=90+1100*scan
        d.line((x,y-15,x,y+185),fill=FG,width=3)

def draw_scene(i,t,secs):
    im=Image.new('RGB',(W,H),BG)
    d=ImageDraw.Draw(im)
    label(d,65,42,'ELFheim / construção',DIM,18,'lm',True)
    label(d,1215,42,f'{i+1:02d} / {len(SCRIPT):02d}',DIM,18,'rm',True)
    label(d,640,112,SCRIPT[i][0],FG,37)
    p=t/secs
    if i==0:
        z=ease((p-.1)/.6)
        box(d,mix(410,180,z),260,360,200,'Aplicativo ELF',BLUE,30)
        box(d,mix(1350,680,z),260,330,200,'Proteção',GOLD,30)
        if p>.65:
            label(d,640,535,'Construir o arquivo ≠ executar o aplicativo',FG,25)
    elif i==1:
        box(d,490,230,300,95,'OpenSSL · RSA',FG,28)
        spread=ease(p*2.5)
        for x,c,txt in [(mix(600,300,spread),RED,'privada · emissor'),(mix(600,880,spread),GREEN,'pública · proteção')]:
            packet(d,(640,325),(x+35,410),t*.4,c)
            key(d,x,440,c)
            label(d,x+35,510,txt,c,24)
        label(d,640,585,'geração externa • RSA-2048',DIM,21)
    elif i==2:
        names=['ELFH','versão','usuário','produto','emissão','validade']
        for j,n in enumerate(names):
            x=120+j*174
            y=mix(210,300,(p*3-j*.12))
            box(d,x,y,164,75,n,BLUE,21)
        if p>.25:
            label(d,640,405,'34 bytes de metadados',BLUE,25)
            key(d,190,490,RED)
            packet(d,(320,490),(490,490),t*.4,GOLD)
            box(d,490,450,540*ease((p-.25)*4),80,'assinatura · 256 bytes' if p>.4 else '',GOLD)
        if p>.68:
            label(d,640,580,'34 + 256 = 290 bytes → Base64 → license.txt',FG,27)
    elif i==3:
        for j,(txt,c) in enumerate([('aplicativo',BLUE),('licença',GOLD),('chave pública',GREEN)]):
            box(d,110,220+j*115,240,75,txt,c)
            packet(d,(350,257+j*115),(530,370),t*.35+j*.2,c)
        box(d,530,290,220,160,'protect',FG,32)
        checks=['estrutura ELF','assinatura','intervalo de datas']
        for j,n in enumerate(checks):
            if p>(j+1)*.18:
                label(d,830,270+j*90,'✓  '+n,GREEN,24,'lm')
        if p>.7:
            label(d,640,585,'Falhou? A construção é interrompida.',RED,24)
    elif i==4:
        lines=['entry.S','authenticate.S','runtime.S','antidebug.S']
        for j,n in enumerate(lines):
            box(d,mix(100,510,(p-.3)*2),215+j*85,270,65,n,BLUE,23)
        if p<.55:
            packet(d,(390,370),(800,370),t*.5)
            label(d,600,315,'as + ld',FG,28,mono=True)
        if p>.5:
            box(d,800,240,340,280,'',GREEN)
            label(d,970,280,'CLI ELFheim',GREEN,28)
            box(d,840,350,260,110,'stub.bin',GOLD,28)
        label(d,640,610,'Assembly montado no build do CLI',DIM,24)
    elif i==5:
        split=ease(p*2)
        for x,w,c,title,ls in [(mix(360,100,split),460,GREEN,'BOOTSTRAP',['entrada','autenticação inicial','SHA / RSA / cifra']),(mix(360,720,split),460,GOLD,'SEGUNDO ESTÁGIO',['validador + monitor','anti-tamper','anti-debug'])]:
            box(d,x,230,w,300,'',c)
            label(d,x+w/2,275,title,c,25)
            for j,l in enumerate(ls):
                if p>j*.15:
                    label(d,x+w/2,345+j*62,l,FG,25)
        label(d,640,600,'Rotinas incorporadas, ainda não executadas',DIM,24)
    elif i==6:
        label(d,310,225,'aleatoriedade do sistema',DIM,24)
        for j in range(32):
            x=105+(j%8)*52;y=285+(j//8)*45
            value=(j*71+int(min(t,3)*8))%256
            box(d,x,y,45,35,f'{value:02x}',BLUE,17)
        label(d,310,515,'x1 · 32 bytes',BLUE,27)
        key(d,760,290,GOLD)
        label(d,965,290,'pública',GOLD,24)
        key(d,760,410,RED)
        label(d,1000,410,'privada temporária',RED,22)
        if p>.55:
            d.line((730,455,1120,455),fill=RED,width=2)
            label(d,925,505,'não vai para o arquivo',RED,22)
        label(d,640,600,'+ licença binária + descritores do código',FG,25)
    elif i==7:
        for row,c in enumerate([GREEN,GOLD]):
            label(d,80,245+row*140,'emissor' if row==0 else 'integridade',c,21,'lm')
            for j in range(12):
                target=(j*5+3)%12
                x=mix(260+j*68,260+target*68,(p-.2)*2.2)
                y=215+row*140+math.sin(ease((p-.2)*2.2)*math.pi)*((j%3)-1)*70
                box(d,x,y,58,70,f'{j:02d}' if p<.55 else f'{(j*31+57)%256:02x}',c,20)
        if p>.6:
            label(d,640,500,'fragmentar → embaralhar → mascarar',FG,29)
            label(d,640,560,'tabelas: onde está cada pedaço e como remontá-lo',DIM,22)
    elif i==8:
        binary(d)
        offset=mix(390,0,p*2)
        if offset>0:
            d.rectangle((650,270,1279,465),fill=BG)
            box(d,650+offset,280,540,170,'Imagem de proteção',GOLD,29)
        if p>.3:
            label(d,650,220,'anexar em limite de página',DIM,23)
        if p>.45:
            label(d,640,525,'PT_NOTE → PT_LOAD  [ R · X ]',FG,29,mono=True)
        if p>.66:
            arrow(d,(160,280),(740,280),GREEN)
            label(d,445,245,'e_entry → bootstrap',GREEN,24,mono=True)
            label(d,640,585,'Entrada original guardada no pacote',DIM,23)
    elif i==9:
        binary(d,260,scan=(t*.12)%1)
        label(d,640,205,'Representação esperada • antes da cifra externa',FG,25)
        packet(d,(640,450),(640,515),t*.5,GOLD)
        box(d,430,515,420,75,'SHA-256 → assinatura',GOLD,27)
        label(d,640,625,'x1 + código + imagem • slots de assinatura = 0',DIM,22)
    elif i==10:
        binary(d,280)
        sweep=ease((p-.2)*1.8)
        d.rectangle((831,345,831+358*sweep,444),fill='#50452f')
        for j in range(int(14*sweep)):
            for r in range(3):
                label(d,844+j*24,365+r*26,f'{(j*79+r*37+int(t*7))%256:02x}',GOLD,14,mono=True)
        label(d,640,210,'x1 + SHA-256(prefixo) → K → fluxo XOR',GOLD,27)
        label(d,450,510,'permanece em claro',BLUE,25)
        label(d,1010,510,'região cifrada',GOLD,25)
        label(d,640,600,'A cifra não cobre o aplicativo original',FG,28)
    elif i==11:
        binary(d,250,True,scan=(t*.12)%1)
        for j,txt in enumerate(['assinatura de disco','assinatura de memória']):
            x=230+j*460
            box(d,x,505,360,70,txt,GOLD if j==0 else GREEN,23)
            if p>.45:
                packet(d,(x+180,505),(740,420),t*.3+j*.5,GOLD if j==0 else GREEN)
        label(d,640,620,'Hash do arquivo cifrado • slots zerados antes de assinar',DIM,22)
    else:
        binary(d,260,True)
        label(d,640,500,'aplicativo-protegido',FG,36,mono=True)
        label(d,640,565,'Licença + integridade + ofuscação',GREEN,27)
        if p>.65:
            label(d,640,625,'Fim da construção. Nenhuma execução demonstrada.',DIM,23)
    d.rectangle((65,683,1215,686),fill='#303238')
    d.rectangle((65,683,65+1150*(i+p)/len(SCRIPT),686),fill=GREEN)
    return im

def stamp(t):
    ms=round(t*1000)
    return f'{ms//3600000:02d}:{ms//60000%60:02d}:{ms//1000%60:02d},{ms%1000:03d}'

def main():
    lib=espeakng_loader.load_library()
    rate=lib.espeak_Initialize(2,0,str(espeakng_loader.get_data_path()).encode(),0)
    lib.espeak_SetVoiceByName(b'pt-br')
    lib.espeak_SetParameter(1,158,0)
    samples=[]
    cbtype=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.POINTER(ctypes.c_short),ctypes.c_int,ctypes.c_void_p)
    @cbtype
    def receive(wav,count,events):
        if wav and count:
            samples.append(ctypes.string_at(wav,count*2))
        return 0
    lib.espeak_SetSynthCallback(receive)
    allsubs=[]
    offset=0
    parts=[]
    for i,(title,sentences) in enumerate(SCRIPT):
        pcm=b'\0'*int(rate*.3)*2
        cues=[]
        for sentence in sentences:
            samples.clear()
            spoken=sentence.replace('ELFheim','Élf raim').replace('gen-key','gen qui').replace('gen-license','gen láicense').replace('Protect','Protéct').replace('protect','protéct').replace('bootstrap','búts trap').replace('stub','stâb').replace('XOR','ou exclusivo')
            data=spoken.encode()+b'\0'
            lib.espeak_Synth(data,len(data),0,1,0,1,None,None)
            lib.espeak_Synchronize()
            start=len(pcm)/(rate*2)
            pcm+=b''.join(samples)
            end=len(pcm)/(rate*2)
            cues.append((start,end,sentence))
            pcm+=b'\0'*int(rate*.25)*2
        pcm+=b'\0'*int(rate*.4)*2
        seconds=len(pcm)/(rate*2)
        frames=math.ceil(seconds*FPS)
        seconds=frames/FPS
        wavpath=ROOT/f'voz-{i:02d}.wav'
        with wave.open(str(wavpath),'wb') as f:
            f.setnchannels(1);f.setsampwidth(2);f.setframerate(rate);f.writeframes(pcm)
        dest=ROOT/f'parte-{i:02d}.mp4'
        cmd=['ffmpeg','-y','-loglevel','error','-f','rawvideo','-pix_fmt','rgb24','-s',f'{W}x{H}','-r',str(FPS),'-i','pipe:0','-i',str(wavpath),'-af','apad','-t',str(seconds),'-c:v','libx264','-preset','ultrafast','-crf','22','-pix_fmt','yuv420p','-c:a','aac','-b:a','128k',str(dest)]
        selected=os.environ.get('ELFHEIM_VIDEO_SCENES')
        if selected is None or str(i) in selected.split(',') or not dest.exists():
            proc=subprocess.Popen(cmd,stdin=subprocess.PIPE)
            for frame in range(frames):
                im=draw_scene(i,frame/FPS,seconds)
                proc.stdin.write(im.tobytes())
            proc.stdin.close()
            if proc.wait()!=0:
                raise RuntimeError('ffmpeg failed')
        draw_scene(i,seconds*.72,seconds).save(ROOT/f'preview-{i:02d}.png')
        for start,end,sentence in cues:
            allsubs.append(f'{len(allsubs)+1}\n{stamp(offset+start)} --> {stamp(offset+end)}\n{sentence}\n')
        offset+=seconds
        parts.append(f"file '{dest.name}'")
        print(f'{i+1}/{len(SCRIPT)}: {title} ({seconds:.1f}s)',flush=True)
    (ROOT/'partes.txt').write_text('\n'.join(parts))
    (ROOT/'legendas.srt').write_text('\n'.join(allsubs))
    (ROOT/'roteiro.md').write_text('# ELFheim: construção do arquivo protegido\n\n'+'\n\n'.join('## '+title+'\n\n'+' '.join(sentences) for title,sentences in SCRIPT))
    subprocess.run(['ffmpeg','-y','-loglevel','error','-f','concat','-safe','0','-i',str(ROOT/'partes.txt'),'-i',str(ROOT/'legendas.srt'),'-map','0:v','-map','0:a','-map','1:s','-c:v','libx264','-preset','fast','-crf','20','-c:a','copy','-c:s','mov_text','-metadata:s:a:0','language=por','-metadata:s:s:0','language=por','-movflags','+faststart',str(ROOT/'elfheim-animado-narrado.mp4')],check=True)
    print(f'Pronto: {offset:.1f}s',flush=True)

if __name__=='__main__':
    main()
