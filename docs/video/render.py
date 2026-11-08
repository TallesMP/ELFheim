from pathlib import Path
import math
import subprocess
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
W, H, FPS, SECONDS = 1280, 720, 24, 12
BG = '#0b1220'
WHITE = '#eef4ff'
MUTED = '#a5b4cb'
COLORS = ['#56d6c9', '#87aaff', '#ffc56e']
FONT = '/usr/share/fonts/TTF/DejaVuSans.ttf'
BOLD = '/usr/share/fonts/TTF/DejaVuSans-Bold.ttf'
SCENES = [
    ('VISÃO GERAL', 'Como o ELFheim protege um ELF',
     ['Chaves RSA', 'Licença assinada', 'ELF protegido'],
     ['Identidade do emissor', 'Autorização incorporada', 'Código + dados de proteção'],
     'Vamos acompanhar a construção do arquivo protegido, desde as chaves até a injeção das rotinas assembly.',
     'Escopo: preparação e proteção. O vídeo termina antes da execução do arquivo final.', 'flow'),
    ('01 · CHAVES', 'Primeiro: criar o par do desenvolvedor',
     ['OpenSSL', 'Chave privada', 'Chave pública'],
     ['Gera RSA de 2048 bits', 'Assina licenças', 'Verifica assinaturas'],
     'O ELFheim não possui um comando gen-key. O par é gerado externamente; a chave privada permanece com o emissor.',
     'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out privada.pem\nopenssl pkey -in privada.pem -pubout -out publica.pem', 'split'),
    ('02 · GEN-LICENSE', 'Transformar dados em uma licença',
     ['Usuário + produto', 'Emissão + validade', '34 bytes'],
     ['Identificadores declarados', 'Agora + dias × 86.400', 'Metadados serializados'],
     'gen-license reúne usuário, produto e datas. O formato começa com ELFH e versão 1. A validade padrão é de 30 dias.',
     './elfheim gen-license --private-key privada.pem --user-id 123\n  --product-id 7 --valid-days 30 --output license.txt', 'flow'),
    ('02 · GEN-LICENSE', 'Assinar e exportar o token',
     ['Metadados', 'Assinatura RSA', 'license.txt'],
     ['34 bytes', '256 bytes com RSA-2048', 'Base64 dos 290 bytes'],
     'A chave privada assina os metadados com RSA PKCS#1 v1.5 e SHA-256. Base64 apenas transforma o resultado em texto.',
     'Alterar usuário, produto ou datas invalida a assinatura. A chave privada não vai para o token.', 'flow'),
    ('03 · PROTECT', 'As três entradas da proteção',
     ['Aplicativo ELF', 'Chave pública', 'Licença'],
     ['Arquivo original', 'Do desenvolvedor', 'Token em Base64'],
     'protect recebe o aplicativo, a chave pública e a licença. Ele prepara uma nova saída com a licença incorporada.',
     './elfheim protect --input aplicativo --public-key publica.pem\n  --license license.txt --output aplicativo-protegido', 'merge'),
    ('03 · PROTECT', 'Conferir se o ELF é compatível',
     ['ELF64 x86-64', 'Segmentos válidos', 'Espaço para injetar'],
     ['Little-endian; EXEC ou DYN', 'Código legível e não gravável', 'Reaproveitar um PT_NOTE'],
     'inspect valida a estrutura e rejeita alterações de código por relocação. placement calcula onde anexar a imagem de proteção.',
     'O novo segmento é posicionado com alinhamento de página. O aplicativo ainda não está sendo executado.', 'flow'),
    ('03 · PROTECT', 'Validar a licença recebida',
     ['Decodificar', 'Verificar assinatura', 'Conferir intervalo'],
     ['Base64 → 290 bytes', 'Usa a chave pública', 'Emissão ≥ 0; fim ≥ início'],
     'O protetor confere tamanho, magic, versão, assinatura e coerência das datas. Uma falha interrompe a construção.',
     'Nesta fase não se compara a validade com o horário atual. user_id e product_id não são confrontados com valores esperados.', 'flow'),
    ('04 · ROTINAS ASSEMBLY', 'As rotinas já vêm compiladas no CLI',
     ['Arquivos .S', 'GNU as + ld', 'STUB'],
     ['Código assembly x86-64', 'build.rs gera stub.bin', 'Bytes incorporados ao Rust'],
     'Antes de usar protect, o build do ELFheim monta as rotinas. protect copia esses bytes para montar a imagem a ser injetada.',
     'Não se compila assembly a cada proteção. A imagem binária bruta não leva uma tabela com os nomes das rotinas.', 'flow'),
    ('04 · ROTINAS ASSEMBLY', 'Dois grupos dentro do pacote',
     ['Bootstrap em claro', 'Segundo estágio', 'Dados anexados'],
     ['Entrada, cifra, SHA e RSA', 'Validador, monitor, anti-debug', 'Licença, chaves e descritores'],
     'O bootstrap inclui a autenticação inicial. O segundo estágio reúne as verificações periódicas. Aqui apenas empacotamos essas rotinas.',
     'Os bytes do bootstrap precisam permanecer em claro. O segundo estágio e os dados posteriores receberão a cifra externa.', 'flow'),
    ('05 · INTEGRIDADE', 'Criar material exclusivo desta saída',
     ['OsRng', 'x1: 32 bytes', 'Novo par RSA'],
     ['Aleatoriedade do sistema', 'Máscaras e derivação', 'Assinaturas de integridade'],
     'protect gera x1 e um par RSA temporário. Esse par é diferente do par do desenvolvedor que emitiu a licença.',
     'A chave privada de integridade só é usada na construção e não é serializada. x1 fica no cabeçalho, em claro.', 'split'),
    ('06 · MONTAGEM', 'Acrescentar licença e descritores',
     ['Imagem STUB', 'Regiões executáveis', 'Licença binária'],
     ['Base da imagem injetada', 'Endereço, tamanho e offset', '290 bytes, sem Base64'],
     'O protetor registra os segmentos de código originais e anexa a licença. O cabeçalho guardará os offsets desses dados.',
     'A tabela descreve quais regiões terão sua integridade conferida. Ela não copia nem cifra o código original.', 'flow'),
    ('06 · OFUSCAÇÃO', 'Fragmentar as duas chaves públicas',
     ['Chaves completas', 'Fragmentos + XOR', 'Tabelas codificadas'],
     ['Desenvolvedor e integridade', 'Ordem e preenchimento aleatórios', 'Origem, tamanho e destino'],
     'Cada chave é dividida, embaralhada e mascarada com x1. As tabelas permitem sua reconstrução pelas rotinas incorporadas.',
     'Os fragmentos ficam na imagem acrescentada. Essa ofuscação dificulta a localização, mas não transforma chaves públicas em segredos.', 'fragments'),
    ('06 · OFUSCAÇÃO', 'Completar o cabeçalho e mascarar strings',
     ['Offsets + parâmetros', 'Referência da chave', 'Strings com XOR'],
     ['Entry original, licença, tabelas', 'SHA-256 da chave de integridade', '/proc, status e TracerPid'],
     'O cabeçalho recebe x1 e os parâmetros. O protetor grava o hash da chave de integridade e mascara quatro strings usadas pelo runtime.',
     'O dispatcher e a rotina-isca já estão no assembly. protect não reescreve o fluxo das funções do aplicativo.', 'flow'),
    ('07 · INJEÇÃO', 'Acrescentar a imagem ao executável',
     ['Anexar bytes', 'PT_NOTE → PT_LOAD', 'Novo e_entry'],
     ['elf::inject copia a imagem', 'Segmento de leitura e execução', 'Aponta para o bootstrap'],
     'A imagem é anexada ao final do ELF. Um program header passa a descrevê-la como carregável e o entry point é redirecionado.',
     'O endereço de entrada original é preservado no cabeçalho ELFheim. Os cabeçalhos do arquivo já ficam no layout final.', 'flow'),
    ('08 · ASSINATURA 1', 'Assinar a memória esperada',
     ['Código original', 'Imagem sem cifra externa', 'Assinatura de memória'],
     ['Segmentos executáveis + zeros', 'Strings e chaves ainda mascaradas', 'Produzida pela chave temporária'],
     'Antes de cifrar, o protetor calcula a representação esperada da memória. Não inicia o aplicativo: usa os bytes e o layout do arquivo.',
     'O hash recebe x1 como prefixo. Os espaços das duas assinaturas são tratados como zeros para evitar circularidade.', 'merge'),
    ('09 · CIFRA', 'Cifrar o segundo estágio e seus dados',
     ['x1 + hash do prefixo', 'Chave derivada K', 'XOR por blocos'],
     ['Arquivo com cabeçalhos finais', 'SHA-256 da concatenação', 'SHA-256 de K + contador'],
     'crypt cifra do início do segundo estágio até o fim da imagem. Inclui monitor, validador, licença e fragmentos das chaves.',
     'O aplicativo original e o bootstrap permanecem em claro. Os elementos para derivar K estão no próprio arquivo.', 'flow'),
    ('10 · ASSINATURA 2', 'Assinar o arquivo já cifrado',
     ['Arquivo final cifrado', 'Hash normalizado', 'Assinatura de disco'],
     ['Inclui ELF, bootstrap e payload', 'x1 + arquivo; slots zerados', 'RSA da chave de integridade'],
     'A assinatura de disco é calculada depois da cifra. Em seguida, as assinaturas de disco e de memória são gravadas em seus espaços.',
     'Memória: referência anterior à cifra externa. Disco: referência posterior à cifra externa.', 'flow'),
    ('11 · RESULTADO', 'O que fica no arquivo distribuído',
     ['Aplicativo original', 'Bootstrap ELFheim', 'Estágio + dados'],
     ['Código permanece em claro', 'Cabeçalho e criptografia em claro', 'Cifrados; licença incorporada'],
     'O CLI grava a saída com permissão 0755. A chave privada do desenvolvedor e a chave privada temporária não fazem parte do arquivo.',
     'Resultado: aplicativo-protegido. A construção terminou; nenhuma execução desse binário é mostrada neste vídeo.', 'flow'),
    ('RECAPITULAÇÃO', 'Chaves → licença → proteção → arquivo',
     ['Emitir', 'Montar e proteger', 'Distribuir'],
     ['RSA externo + gen-license', 'Validar, injetar, assinar e cifrar', 'Executável com runtime e licença'],
     'A licença comprova a emissão. As assinaturas registram integridade. A ofuscação dificulta a análise das rotinas acrescentadas.',
     'Baseado no código atual: src/main.rs, license.rs, loader.rs, payload.rs, elf.rs e stub/asm. Formato ELFHRUN4.', 'flow'),
]


def font(size, bold=False):
    return ImageFont.truetype(BOLD if bold else FONT, size)


def wrapped(draw, text, xy, width, size, color=WHITE, bold=False, gap=10):
    x, y = xy
    f = font(size, bold)
    for para in text.split('\n'):
        line = ''
        for word in para.split():
            candidate = (line + ' ' + word).strip()
            if draw.textlength(candidate, font=f) > width and line:
                draw.text((x, y), line, font=f, fill=color)
                y += size + gap
                line = word
            else:
                line = candidate
        draw.text((x, y), line, font=f, fill=color)
        y += size + gap
    return y


def render(index, t):
    chapter, title, labels, details, narration, note, kind = SCENES[index]
    im = Image.new('RGB', (W, H), BG)
    d = ImageDraw.Draw(im)
    for x in range(0, W, 40):
        d.line((x, 0, x, H), fill='#101c2d')
    d.text((54, 28), 'ELFheim / COMO É CONSTRUÍDO', font=font(17, True), fill=MUTED)
    d.text((1100, 28), f'{index + 1:02d} / {len(SCENES):02d}', font=font(17), fill=MUTED)
    d.text((54, 81), chapter, font=font(18, True), fill=COLORS[0])
    wrapped(d, title, (54, 119), 1180, 35, bold=True)
    for i in range(3):
        p = max(0, min(1, (t - i * .65) / .8))
        p = 1 - (1 - p) ** 3
        if p <= 0:
            continue
        x, y = 54 + i * 408, int(239 + (1 - p) * 35)
        d.rounded_rectangle((x, y, x + 356, y + 138), radius=18, fill='#17263b', outline=COLORS[i], width=2)
        d.text((x + 19, y + 14), f'0{i + 1}', font=font(15, True), fill=COLORS[i])
        wrapped(d, labels[i], (x + 19, y + 43), 324, 21, bold=True, gap=4)
        wrapped(d, details[i], (x + 19, y + 96), 324, 15, MUTED, gap=3)
        if i < 2:
            a, b = x + 364, x + 398
            d.line((a, 306, b, 306), fill=MUTED, width=2)
            d.polygon([(b, 306), (b - 8, 301), (b - 8, 311)], fill=MUTED)
            q = ((t - i * .65) % 2) / 2
            cx = a + q * (b - a)
            d.ellipse((cx - 4, 302, cx + 4, 310), fill=COLORS[0])
    if kind == 'fragments':
        for i in range(12):
            initial = 90 + i * 91
            target = 90 + ((i * 5) % 12) * 91
            p = (1 - math.cos(min(1, max(0, (t - 2) / 3)) * math.pi)) / 2
            x = initial + (target - initial) * p
            y = 400 + math.sin(p * math.pi) * (18 if i % 2 else -18)
            d.rounded_rectangle((x, y, x + 65, y + 14), radius=4, fill=COLORS[i % 3])
    else:
        for i in range(28):
            x = 56 + i * 43
            active = (i + int(t * 5)) % 28 < 5
            d.rounded_rectangle((x, 404, x + 28, 411), radius=3, fill=COLORS[index % 3] if active else '#223149')
    wrapped(d, narration, (54, 452), 1168, 24, gap=9)
    d.rounded_rectangle((44, 567, 1236, 665), radius=12, fill='#142136')
    wrapped(d, note, (62, 583), 1150, 18, MUTED, gap=8)
    d.rectangle((0, 707, W, 719), fill='#1a2940')
    d.rectangle((0, 707, int(W * (index + t / SECONDS) / len(SCENES)), 719), fill=COLORS[0])
    edge = min(1, t / .35, (SECONDS - t) / .35)
    if edge < 1:
        im = Image.blend(Image.new('RGB', (W, H), BG), im, max(0, edge))
    return im


def timestamp(seconds):
    return f'{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d},000'


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    output = ROOT / 'elfheim-fluxo-de-protecao.mp4'
    subtitles = []
    script = ['# ELFheim — roteiro do vídeo', '', 'Vídeo sem narração; explicações escritas em português. 1280 × 720, 24 fps.', '']
    for i, scene in enumerate(SCENES):
        subtitles.append(f'{i + 1}\n{timestamp(i * SECONDS)} --> {timestamp((i + 1) * SECONDS)}\n{scene[4]}\n')
        script.extend([f'## {timestamp(i * SECONDS)[:8]} — {scene[1]}', '', scene[4], '', scene[5], ''])
        render(i, 5).save(ROOT / f'quadro-{i + 1:02d}.png')
    (ROOT / 'legendas.srt').write_text('\n'.join(subtitles), encoding='utf-8')
    (ROOT / 'roteiro.md').write_text('\n'.join(script), encoding='utf-8')
    cmd = ['ffmpeg', '-y', '-loglevel', 'error', '-f', 'rawvideo', '-vcodec', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-', '-i', str(ROOT / 'legendas.srt'), '-map', '0:v', '-map', '1:s', '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '21', '-pix_fmt', 'yuv420p', '-c:s', 'mov_text', '-metadata:s:s:0', 'language=por', '-metadata', 'title=ELFheim — fluxo de proteção', '-movflags', '+faststart', str(output)]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    for index in range(len(SCENES)):
        for frame in range(SECONDS * FPS):
            proc.stdin.write(render(index, frame / FPS).tobytes())
        print(f'Cena {index + 1}/{len(SCENES)} renderizada', flush=True)
    proc.stdin.close()
    if proc.wait() != 0:
        raise RuntimeError('Falha ao codificar vídeo')
    print(output, flush=True)


if __name__ == '__main__':
    main()
