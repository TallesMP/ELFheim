# ELFheim — fluxo de proteção

Vídeo didático em português, com diagramas animados, transições e textos explicativos. A versão principal possui narração sintetizada localmente com eSpeak NG em português brasileiro. Não demonstra a execução do binário protegido.

- Versão narrada: `elfheim-fluxo-de-protecao-narrado.mp4`.
- Legendas da versão narrada: `legendas-narrado.srt` (resumos explicativos das cenas, não transcrição integral da voz).
- Gerador da narração e sincronização: `narrar.py`, com dependências `espeakng-loader` e `pillow`.
- A narração é processada offline; o roteiro não foi enviado a serviços de voz.

## Versão visual original

- Arquivo: `elfheim-fluxo-de-protecao.mp4`
- Duração: 3 minutos e 48 segundos.
- Formato: 1280 × 720, 24 fps, H.264.
- Legendas: explicações no próprio vídeo e faixa selecionável em português; arquivo externo `legendas.srt`.
- Roteiro: `roteiro.md`.
- Quadros de revisão: `quadro-01.png` até `quadro-19.png`.

## Conteúdo

1. Visão geral da construção.
2. Geração externa do par RSA com OpenSSL. O CLI atual não possui `gen-key`.
3. `gen-license`: metadados, assinatura e token Base64.
4. `protect`: entradas, inspeção do ELF e validação prévia da licença.
5. Preparação das rotinas assembly no build e incorporação do STUB.
6. Geração de x1 e do par RSA de integridade.
7. Montagem, fragmentação das chaves e mascaramento de strings.
8. Injeção dos bytes, conversão de PT_NOTE e novo entry point.
9. Assinatura da memória esperada, cifra e assinatura de disco.
10. Gravação e composição do executável final.

## Reproduzir a renderização

Requer Python 3, Pillow, FFmpeg com libx264 e fontes DejaVu Sans nos caminhos definidos em `render.py`.

```bash
python3 docs/video/render.py
```

A renderização gera os artefatos apenas nesta pasta. Os comandos exibidos no vídeo são exemplos: nenhuma chave foi gerada e nenhum executável foi protegido para produzir a animação.
