# ELFheim — animação sincronizada à fala

`elfheim-fluxo-animado.mp4` é a terceira versão do vídeo: 1280 × 720, 24 quadros por segundo, áudio em português e legendas selecionáveis.

A timeline é dividida pelas frases reais da narração de `../v2/legendas.srt`. Cada frase controla uma transformação visual própria: montagem, assinatura, codificação, fragmentação, embaralhamento, anexação, varredura ou escrita dos bytes. As transformações avançam ao longo da fala. Os números hexadecimais são exemplos ilustrativos, e as proporções do arquivo são esquemáticas.

A narração é a voz sintética local já utilizada na versão anterior. O escopo termina na gravação do executável protegido.

Para renderizar com Python, Pillow, espeakng-loader, fontes DejaVu e FFmpeg instalados:

```
python animar.py --preview
python animar.py
```

`--preview` gera três quadros por frase para revisar início, meio e fim da animação. O script utiliza o roteiro e os WAVs existentes em `../v2/`. Nenhum código do protetor é alterado.
