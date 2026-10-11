# Proteção da aplicação — formato 5

`elfheim protect` cifra por padrão os bytes dos segmentos executáveis da aplicação,
incluindo suas funções e PLT, e as seções `.rodata`, `.rodata.*`, `.srodata` e
`.srodata.*` identificadas em segmentos somente leitura. Cabeçalhos necessários ao
carregamento são preservados. O arquivo de entrada não é alterado.

Os conteúdos de seções não carregáveis são apagados na saída: tabelas estáticas
de símbolos e seus nomes, informações de depuração, comentários e outros
metadados não alocados. A tabela de seções também é removida. O identificador
fixo do runtime é substituído por bytes aleatórios a cada proteção.

Os nomes obrigatórios de importação e exportação em `.dynsym`/`.dynstr` são
preservados: o dynamic linker usa esses nomes para resolver símbolos entre
módulos. Renomeá-los arbitrariamente quebraria importações, interposição e
`dlsym`. Isso segue as regras de
[resolução de símbolos da ABI ELF](https://gabi.xinuos.com/elf/08-dynamic.html).
Também são preservados relocations, tabelas de hash e versões dinâmicas, TLS,
unwind e dados mutáveis. Sem section headers na entrada, a cifra cobre o código,
mas não tenta adivinhar onde ficaria `.rodata`.

Cada região tem uma chave derivada de `x1`, endereço virtual, tamanho e um domínio
próprio. A aplicação é cifrada antes de derivar a chave do segundo estágio. O
bootstrap autentica o arquivo, e o estágio autenticado valida a licença antes de
restaurar a aplicação em memória. A decifração usa `filesz`, respeita páginas e
load bias e alterna RW → R/RX, sem RWX. As regiões restauradas integram a
verificação periódica de integridade.

A versão rejeita preinitializers e resolvers IFUNC dinâmicos da aplicação, pois
eles podem executar antes do bootstrap. Não suporta bibliotecas que chamem
funções da aplicação durante inicialização anterior a `e_entry`. Layouts com
relocations sobre as regiões cifradas, aliases de arquivo ou páginas com
permissões conflitantes também são rejeitados explicitamente.

O bootstrap precisa continuar em claro, e as fronteiras dos segmentos ELF ainda
são visíveis. A cifra aumenta o trabalho de análise estática; não promete tornar
o ELFheim indistinguível nem manter o código secreto depois que for restaurado
na memória. Os materiais de derivação continuam presentes no executável.

As tabelas do formato 5 e a ordem das assinaturas estão em
[stub/FORMATO.md](../stub/FORMATO.md). Binários produzidos por versões anteriores
devem ser protegidos novamente a partir de seus originais. Os vídeos anteriores
descrevem o formato 4 e não incluem esta cifra da aplicação.

Validação realizada: build debug e release, formatação e Clippy estrito;
execução de fixtures Rust PIE, ET_EXEC e static-PIE com inicializadores, threads
e unwinding; relocations RELR; resolução de funções e variáveis exportadas por
`dlsym`; executáveis de sistema `true` e `printf`; layout com cabeçalhos e código
no mesmo segmento e extensão BSS. A comparação dos arquivos confirmou a cifra
do código e da `.rodata`, o apagamento de símbolos/debug e a ausência do marcador
fixo. Adulterações em disco impediram o início da aplicação; adulterar `.rodata`
restaurada em memória levou ao encerramento pelo monitor. Preinitializers e
IFUNCs dinâmicos foram recusados com erro no protetor. Os ensaios iniciais usaram
arquivos temporários. Agora há uma suíte reproduzível em
`tests/application_protection.rs`, executada com
`cargo test --offline --test application_protection -- --test-threads=1`.
A cobertura e os requisitos estão em [divergencias.md](../divergencias.md).
