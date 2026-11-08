# ELFheim — vídeo animado, versão 2

Arquivo final: `elfheim-animado-narrado.mp4`.

Vídeo em 1280 × 720, 24 fps, com narração sintética local em português e legendas selecionáveis. O roteiro acompanha a construção do arquivo protegido, sem demonstrar a execução do aplicativo final.

Os diagramas são esquemáticos, não estão em escala e usam bytes ilustrativos. A animação destaca alguns dos arquivos assembly, não o inventário completo do repositório.

As animações mostram separação das chaves, composição da licença, circulação de dados, fragmentação e embaralhamento, anexação da imagem ao ELF e avanço da cifra sobre o segundo estágio. A narração e as legendas estão em `roteiro.md` e `legendas.srt`.

O link do YouTube fornecido como referência não pôde ser carregado neste ambiente. Esta versão aplica a orientação de animação técnica com diagramas e menos texto, sem afirmar reproduzir a edição do vídeo de referência.

Para reproduzir a renderização, são necessários Python, Pillow, espeakng-loader, FFmpeg e as fontes DejaVu Sans. Execute `python produzir.py` no ambiente com essas dependências. A voz é gerada offline; nenhum texto do projeto é enviado a um serviço de síntese.

Base técnica: `src/main.rs`, `src/license.rs`, `src/loader.rs`, `src/payload.rs`, `src/elf.rs` e `stub/asm/`. Nenhum código do protetor foi alterado para produzir este material.
