from pathlib import Path
from html import escape
import cairo
import gi

gi.require_version("Pango", "1.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Pango, PangoCairo


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "docs/divisao-apresentacao-elfheim.pdf"
W, H = 595.276, 841.89
LEFT, RIGHT = 46, 549.276
WIDTH = RIGHT - LEFT
INK = (0.10, 0.16, 0.23)
MUTED = (0.38, 0.43, 0.49)
BLUE = (0.14, 0.36, 0.64)
TEAL = (0.02, 0.43, 0.41)
ORANGE = (0.66, 0.31, 0.12)
PALE = (0.95, 0.96, 0.97)


class Document:
    def __init__(self):
        self.surface = cairo.PDFSurface(str(OUTPUT), W, H)
        self.surface.set_metadata(cairo.PDF_METADATA_TITLE, "ELFheim — divisão da apresentação em duas pessoas")
        self.surface.set_metadata(cairo.PDF_METADATA_AUTHOR, "ELFheim")
        self.context = cairo.Context(self.surface)
        self.page = 0
        self.y = 0
        self.color = TEAL
        self.bounds = []

    def text(self, content, x=LEFT, y=None, width=WIDTH, size=10.5, color=INK, markup=False, measure=False):
        if y is None:
            y = self.y
        layout = PangoCairo.create_layout(self.context)
        PangoCairo.context_set_resolution(layout.get_context(), 72)
        layout.set_font_description(Pango.FontDescription(f"DejaVu Sans {size}"))
        layout.set_width(round(width * Pango.SCALE))
        layout.set_wrap(Pango.WrapMode.WORD_CHAR)
        layout.set_spacing(round(2.0 * Pango.SCALE))
        if markup:
            layout.set_markup(content, -1)
        else:
            layout.set_text(content, -1)
        height = layout.get_size()[1] / Pango.SCALE
        if not measure:
            self.context.set_source_rgb(*color)
            self.context.move_to(x, y)
            PangoCairo.show_layout(self.context, layout)
        return height

    def paragraph(self, content, size=10.5, color=INK, gap=9, markup=False):
        height = self.text(content, size=size, color=color, markup=markup)
        self.y += height + gap
        self.check()

    def check(self):
        if self.y > H - 60:
            raise ValueError(f"Conteúdo excede a área útil na página {self.page}: y={self.y:.1f}")

    def rect(self, x, y, width, height, color):
        self.context.set_source_rgb(*color)
        self.context.rectangle(x, y, width, height)
        self.context.fill()

    def line(self, x1, y1, x2, y2, color=MUTED, thickness=0.5):
        self.context.set_source_rgb(*color)
        self.context.set_line_width(thickness)
        self.context.move_to(x1, y1)
        self.context.line_to(x2, y2)
        self.context.stroke()

    def begin(self, kicker, title, subtitle, color=TEAL):
        self.page += 1
        self.color = color
        self.rect(0, 0, W, H, (1, 1, 1))
        self.rect(LEFT, 35, 28, 4, color)
        self.text("ELFheim  /  roteiro de apresentação", LEFT + 39, 29, WIDTH - 39, 9, MUTED)
        self.text(kicker.upper(), LEFT, 61, WIDTH, 9, color)
        height = self.text(f"<b>{escape(title)}</b>", LEFT, 81, WIDTH, 23, INK, True)
        self.y = 81 + height + 10
        self.paragraph(subtitle, size=10.4, color=MUTED, gap=18)

    def end(self):
        self.check()
        self.bounds.append(round(self.y, 1))
        self.line(LEFT, H - 43, RIGHT, H - 43, (0.82, 0.85, 0.88))
        self.text("Base: artigo-formato5.tex e divergencias.md", LEFT, H - 32, WIDTH - 60, 8, MUTED)
        self.text(f"{self.page} / 4", RIGHT - 34, H - 32, 40, 8, MUTED)
        self.context.show_page()

    def heading(self, value, size=12):
        self.paragraph(f"<b>{escape(value)}</b>", size=size, color=self.color, markup=True, gap=7)

    def item(self, title, body, number=None):
        prefix = f"{number}. " if number is not None else "• "
        self.paragraph(f"<b>{escape(prefix + title)}</b> {escape(body)}", markup=True, gap=8)

    def quote(self, caption, value):
        height = self.text(value, width=WIDTH - 28, size=10.2, measure=True)
        total = height + 39
        self.rect(LEFT, self.y, WIDTH, total, PALE)
        self.rect(LEFT, self.y, 3, total, self.color)
        self.text(caption.upper(), LEFT + 14, self.y + 10, WIDTH - 28, 8, self.color)
        self.text(value, LEFT + 14, self.y + 25, WIDTH - 28, 10.2)
        self.y += total + 11
        self.check()

    def table(self, headers, rows, widths, colors=None):
        x = LEFT
        for header, width in zip(headers, widths):
            self.rect(x, self.y, width, 27, INK)
            self.text(header, x + 9, self.y + 7, width - 18, 9, (1, 1, 1))
            x += width
        self.y += 27
        for index, row in enumerate(rows):
            heights = [self.text(value, width=width - 18, size=9.8, measure=True)
                       for value, width in zip(row, widths)]
            row_height = max(heights) + 18
            self.rect(LEFT, self.y, WIDTH, row_height, PALE if index % 2 == 0 else (1, 1, 1))
            x = LEFT
            for column, (value, width) in enumerate(zip(row, widths)):
                color = colors[index] if colors and column == 1 else INK
                self.text(value, x + 9, self.y + 8, width - 18, 9.8, color)
                x += width
            self.y += row_height
            self.line(LEFT, self.y, RIGHT, self.y, (0.86, 0.88, 0.90))
        self.y += 14
        self.check()

    def finish(self):
        if self.page != 4:
            raise ValueError("O documento deve ter quatro páginas")
        self.surface.finish()
        print(f"PDF gerado: {OUTPUT}")
        print(f"Páginas: {self.page}; fim do conteúdo em cada página: {self.bounds}")


def main():
    document = Document()
    document.begin(
        "Plano geral • duas pessoas",
        "Quem explica o quê",
        "Roteiro de alto nível baseado no formato 5. Os nomes Pessoa 1 e Pessoa 2 podem ser substituídos pelos apresentadores.",
    )
    document.heading("Divisão principal")
    document.item("Pessoa 1:", "validação inteira e ofuscação inteira, além da abertura.")
    document.item("Pessoa 2:", "anti-tampering inteiro, incluindo integridade, monitor e anti-debug, além do fechamento.")
    document.paragraph("Cada seção tem um único responsável. Os tópicos internos servem para organizar a fala dessa mesma pessoa.", size=10, color=MUTED)
    document.heading("Ordem sugerida • 20 minutos")
    document.table(
        ["Bloco", "Quem", "Assunto", "Tempo"],
        [
            ["Abertura", "Pessoa 1", "Problema e visão do ELFheim", "1 min"],
            ["Validação", "Pessoa 1", "Emissão, assinatura e validade", "5 min"],
            ["Anti-tampering", "Pessoa 2", "Integridade, monitor e anti-debug", "8 min"],
            ["Ofuscação", "Pessoa 1", "Chaves, strings, código e símbolos", "4 min"],
            ["Fechamento", "Pessoa 2", "Testes, limites e conclusão", "2 min"],
        ],
        [104, 78, 263.276, 58],
        [BLUE, BLUE, ORANGE, BLUE, ORANGE],
    )
    document.paragraph("Total: 10 minutos por pessoa. O tempo é uma sugestão; mantenham a proporção se a apresentação for mais curta.", size=10, color=MUTED)
    document.heading("Uma pergunta para cada camada")
    document.item("Validação:", "a licença é autêntica e suas datas permitem o uso agora?")
    document.item("Anti-tampering:", "o arquivo e as regiões monitoradas mantêm a integridade esperada?")
    document.item("Ofuscação:", "como dificultar a identificação e a leitura do código e dos dados?")
    document.quote("Abertura sugerida • Pessoa 1", "O ELFheim recebe um programa Linux, incorpora uma licença e acrescenta rotinas de proteção. Vamos explicar como ele verifica a licença, detecta alterações e dificulta a análise do arquivo.")
    document.end()

    document.begin(
        "Pessoa 1 • primeira participação",
        "Validação da licença",
        "Abertura: 1 minuto. Validação: 5 minutos. Toda esta seção fica com a Pessoa 1; ela retomará a palavra para apresentar a ofuscação inteira.",
        BLUE,
    )
    document.heading("Seção inteira • 5 min")
    document.item("Separar emissão de verificação.", "O emissor guarda a chave privada e assina licenças; a pública permite verificar a assinatura sem distribuir a privada. O par é gerado externamente, por exemplo com OpenSSL: não há comando gen-key.", 1)
    document.item("Explicar o que a licença contém.", "Usuário, produto, emissão e expiração são dados assinados. O projeto usa RSA-2048 com SHA-256. Base64 representa o token em texto; não o cifra.", 2)
    document.item("Mostrar o papel dos comandos.", "gen-license emite o token. protect confere sua assinatura e coerência, e incorpora a licença ao novo executável. O usuário final não precisa digitá-la.", 3)
    document.item("Contar a decisão durante a execução.", "O runtime verifica a assinatura e exige uma hora entre emissão e expiração. Também rejeita regressão do relógio durante a mesma execução. O monitor repete essa validação.", 4)
    document.item("Delimitar a política existente.", "Há expiração, mas não hardware binding, flags ou versão autorizada do produto. O campo produto é assinado, porém não é comparado com um produto esperado configurado à parte.", 5)
    document.heading("Exemplos para tornar a decisão concreta")
    document.table(
        ["Situação", "O que explicar"],
        [
            ["Uma data do token é alterada", "A assinatura deixa de corresponder aos dados; a licença é recusada."],
            ["Assinatura correta, prazo encerrado", "A licença continua autêntica, mas a data atual impede seu uso."],
            ["Token autêntico e dentro do prazo", "A validação passa; as verificações de integridade ainda precisam passar."],
        ],
        [180, WIDTH - 180],
    )
    document.quote("Passagem para a Pessoa 2", "A licença pode estar correta, mas o programa ainda pode ter sido alterado. A Pessoa 2 vai apresentar toda a seção de anti-tampering: integridade, monitoramento e anti-debug.")
    document.end()

    document.begin(
        "Pessoa 2 • seção inteira",
        "Anti-tampering",
        "Tempo: 8 minutos. A Pessoa 2 apresenta toda a seção, da referência de integridade à resposta a violações. Anti-debug faz parte desta mesma fala.",
        ORANGE,
    )
    document.heading("O que explicar, nesta ordem")
    document.item("Apresentar a referência de integridade.", "Cada proteção gera um par RSA temporário, diferente do par do emissor. Sua privada assina as referências de integridade e não é gravada no executável; a pública permite verificá-las.", 1)
    document.item("Distinguir disco de memória.", "O arquivo contém regiões cifradas; na memória, elas precisam estar restauradas. Por isso, o ELFheim usa duas referências assinadas, não um único hash igual para as duas representações.", 2)
    document.table(
        ["Referência", "O que compara"],
        [
            ["Disco", "Arquivo final já cifrado, com os slots das assinaturas tratados como zeros."],
            ["Memória", "Código original e dados somente leitura selecionados, restaurados, mais a imagem decifrada do runtime."],
        ],
        [102, WIDTH - 102],
    )
    document.paragraph("Explique os slots zerados em uma frase: uma assinatura não pode depender do próprio valor que será gravado nela. x1 entra como prefixo do hash; não é XOR de todo o arquivo.", size=10.2, color=MUTED)
    document.item("Explicar a liberação do aplicativo.", "O bootstrap autentica o arquivo. O estágio seguinte valida a licença, restaura a aplicação e faz uma verificação completa. Ele cria o monitor, que verifica novamente e sinaliza que a aplicação pode começar.", 3)
    document.item("Mostrar o ciclo contínuo.", "O monitor repete licença, integridade e anti-debug após pausas sorteadas entre 1 e 3 segundos, mais o custo das verificações. Detecta alterações nas regiões cobertas, inclusive na memória.", 4)
    document.item("Apresentar as outras verificações e a resposta.", "Inspeciona TracerPid das tarefas, confere a política de dump e usa uma sondagem RDTSC com limiar fixo. Não usa auto-ptrace permanente nem varredura separada de 0xCC. Ao detectar violação, encerra silenciosamente com exit_group(0).", 5)
    document.quote("Exemplo e passagem para a Pessoa 1", "Se o arquivo mudar, a verificação pode impedir o início; se uma região monitorada mudar na memória, o monitor pode detectar na próxima passagem. Encerramos o anti-tampering. A Pessoa 1 vai apresentar toda a ofuscação.")
    document.end()

    document.begin(
        "Pessoa 1 • segunda participação",
        "Ofuscação",
        "Tempo: 4 minutos. A Pessoa 1 apresenta a seção inteira: dados, código, símbolos e fluxo das rotinas. Depois passa à Pessoa 2 para o fechamento.",
        BLUE,
    )
    document.heading("Seção inteira • 4 min")
    document.item("Chaves públicas fragmentadas.", "As públicas do emissor e da integridade são divididas, embaralhadas e mascaradas. Tabelas codificadas permitem remontá-las. Isso dificulta a localização, mas não transforma públicas em segredos.", 1)
    document.item("Strings mascaradas.", "Caminhos de /proc e o campo TracerPid recebem XOR com x1. Os caminhos são decifrados na pilha durante o uso; seus buffers são limpos.", 2)
    document.item("Alcance da cifra.", "O formato 5 cifra o código da aplicação, sua .rodata identificável e o segundo estágio do ELFheim. O bootstrap e os dados necessários ao carregador ficam em claro.", 3)
    document.item("Símbolos e metadados.", "Símbolos estáticos, depuração, nomes de seções e section headers são removidos. Os nomes dinâmicos necessários a importações, exportações e dlsym são preservados.", 4)
    document.item("Fluxo das rotinas.", "Um dispatcher, um predicado opaco e uma rotina-isca dificultam a leitura direta. Estão no assembly do ELFheim; não há reescrita genérica do fluxo das funções da aplicação.", 5)
    document.item("Restauração para executar.", "Depois da autenticação e da licença válida, o código volta à forma legível na memória. As páginas passam por RW e retornam a R ou RX; a restauração não cria RWX.", 6)
    document.paragraph("Transição: “Concluímos a ofuscação. A Pessoa 2 vai fechar com os testes, os limites e a contribuição do projeto.”", size=10.2, color=BLUE)
    document.color = ORANGE
    document.heading("Fechamento • Pessoa 2 • 2 min")
    document.paragraph("Cite os 5 testes registrados: execução com cifra e remoção de metadados; adulteração em disco; alteração em memória; recusa de inicialização incompatível; e rejeição de metadados inválidos. Eles incluem diferentes variantes de executável. Os cinco passaram, mas não medem resistência à remoção completa do DRM.")
    document.quote("Conclusão sugerida", "A validação confere a licença, o anti-tampering verifica alterações e a ofuscação dificulta a análise. As camadas buscam aumentar o trabalho do atacante, mas o bootstrap e alguns metadados continuam visíveis, e o código restaurado pode ser analisado em memória.")
    document.paragraph("Perguntas: a Pessoa 1 responde por validação e ofuscação; a Pessoa 2, por todo o anti-tampering e pelos resultados. Ambos devem conhecer o fluxo completo.", size=9.8, color=MUTED)
    document.end()
    document.finish()


if __name__ == "__main__":
    main()
