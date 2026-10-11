# Runtime ELFheim — formato 5

O CLI Rust monta `asm/entry.S` com GNU `as --64` e liga uma imagem binária com
`link.ld`. Os includes separam SHA-256, RSA, bootstrap/autenticação, runtime e
anti-debug. Não há dependências Rust no stub, bibliotecas externas no executável
injetado, relocação dinâmica, GOT ou acesso a TLS. Para compilar o protetor,
instale Rust e GNU binutils e execute `cargo build --release`.

## Cabeçalho

Todos os offsets abaixo são relativos ao início da imagem. Campos inteiros são
little-endian; os módulos RSA são big-endian. O primeiro byte da imagem é o novo
entry point, um salto relativo para o bootstrap.

| Offset | Bytes | Conteúdo |
|---|---:|---|
| 0 | 8 | Salto de entrada e alinhamento |
| 8 | 8 | Identificador aleatório por saída; o template interno usa `ELFHRUN5` |
| 16 | 8 | Tamanho total da imagem, múltiplo de 4096 |
| 24 | 8 | Endereço virtual da imagem no ELF |
| 32 | 8 | Entry original do ELF |
| 40 | 8 | Início do estágio cifrado, definido pelo linker |
| 48 | 8 | Início do payload, definido pelo linker |
| 56 | 8 | Tamanho final do arquivo |
| 64 | 8 | Offset da imagem no arquivo |
| 72 | 8 | Número de regiões de integridade da aplicação |
| 80 | 8 | Offset da tabela dessas regiões |
| 88 | 8 | Offset da licença decodificada de 290 bytes |
| 96 | 8 | Offset da tabela de fragmentos da chave do desenvolvedor |
| 104 | 8 | Offset da tabela de fragmentos da chave do protetor |
| 112 | 8 | Pausa mínima do monitor em milissegundos: 1000 |
| 120 | 8 | Amplitude inclusiva da pausa: 2000 milissegundos |
| 128 | 32 | Segredo `x1` |
| 160 | 32 | SHA-256 da chave pública do protetor reconstruída |
| 192 | 256 | Assinatura de disco |
| 448 | 256 | Assinatura de memória |
| 704 | 16 | Caminho `/proc/self/exe` terminado em zero, XOR com `x1` |
| 720 | 8 | Número de regiões cifradas da aplicação, entre 1 e 256 |
| 728 | 8 | Offset da tabela de regiões cifradas |
| 736 | variável | Bootstrap e criptografia necessária ao bootstrap |

## Payload e chaves

Cada registro de integridade tem 24 bytes: `vaddr`, `memsz`, `offset_no_arquivo`.
As regiões incluem os segmentos executáveis originais completos e as seções
somente leitura selecionadas para cifra. Cada registro de cifra tem 32 bytes:
`vaddr`, `filesz`, `offset_no_arquivo`, `flags_PT_LOAD`. Ambas as tabelas ficam no
payload cifrado e autenticado.
A licença contém os 34 bytes de metadados do gerador seguidos da assinatura RSA
de 256 bytes. A assinatura é validada no protetor antes da injeção e novamente em
cada ciclo de runtime. Produto/hardware/flags não foram acrescentados ao formato.

Uma chave reconstruída ocupa 264 bytes: módulo RSA-2048 de 256 bytes big-endian
e expoente público de 8 bytes little-endian, limitado a um valor ímpar entre 3 e
`u32::MAX`. Cada tabela começa pelo número `u64` de fragmentos, seguido de registros
de 24 bytes com offset, tamanho e destino. Para `m = u64_le(x1[0..8])`, esses três
campos são armazenados como `rol64(valor XOR m, r)`, com `r = 17, 29, 41`.
O byte na posição lógica `j` da chave é armazenado com XOR `x1[j % 32]`.
O reconstrutor exige exatamente uma cobertura completa, sem repetições ou lacunas.

## Strings

O estágio cifrado começa com um bloco de 40 bytes para strings, seguido de
alinhamento de 16 bytes antes do código do runtime:

| Offset relativo ao estágio | Bytes | Conteúdo antes do XOR |
|---|---:|---|
| 0 | 16 | `/proc/self/task` e terminador zero |
| 16 | 8 | `status` e dois bytes zero |
| 24 | 16 | `TracerPid:` e seis bytes zero |

Cada string recebe XOR byte a byte com `x1[i]`, começando em `i = 0`, antes da
cifra do estágio completo. Depois de decifrar o estágio, essa camada individual
continua presente. `/proc/self/exe` usa o mesmo XOR no offset 704 do cabeçalho.

Os caminhos são decifrados para buffers de pilha apenas durante `openat`; esses
buffers são limpos imediatamente após a syscall, também nos caminhos de erro.
`TracerPid:` é comparado byte a byte com os dados lidos, sem reconstrução completa.
O buffer de status é limpo após a análise de cada tarefa e ao sair por erro.
O consumo das strings não escreve na imagem RX nem altera o código injetado.

## Autenticação e permissões

`K = SHA256(x1 || SHA256(arquivo[0..offset_injetado]))`. A região desde o início do
estágio cifrado, indicado pelo campo no offset 40 do cabeçalho, até o fim da imagem
recebe XOR com blocos `SHA256(K || contador_u64_le)`.
O contador começa em zero. A assinatura de disco cobre o ciphertext e todos os
demais bytes do arquivo, exceto os slots das duas assinaturas, tratados como zeros.
A assinatura de memória cobre as regiões originais em claro concatenadas,
depois a imagem decifrada inteira com os mesmos slots zerados. Ambos os hashes
recebem `x1` como prefixo e usam RSA PKCS#1 v1.5 com DigestInfo SHA-256.

Antes de derivar `K`, o protetor cifra o código da aplicação e sua `.rodata` com
chaves independentes por região:
`K_regiao = SHA256(x1 || vaddr_u64_le || filesz_u64_le || "ELFHAPP5")`.
O fluxo de cada região também é `SHA256(K_regiao || contador_u64_le)`, começando
em zero. Assim, o prefixo usado para derivar a chave do runtime já contém a
aplicação cifrada, sem criar dependência circular. A assinatura de memória é
calculada antes de ambas as cifras; a de disco é calculada depois de ambas.

O segmento anexado ao ELF é RX. O bootstrap faz uma cópia anônima RW, decifra nela,
autentica a imagem e só então muda essa cópia para RX. O bootstrap e suas funções
criptográficas precisam permanecer em claro para que o código autenticador não
seja executado antes de ser autenticado pelo estágio anterior. O estágio cifrado
contém o validador de licença, o monitor e a lógica de verificação periódica.

O runtime valida a assinatura e as datas da licença antes de restaurar o código
da aplicação. A restauração calcula o load bias para PIE, muda as páginas da
região para RW sem execução, decifra somente os bytes existentes no arquivo e
restaura R ou RX conforme o segmento original. A área `memsz - filesz` não recebe
cifra. A restauração não cria mapeamentos RWX. Depois disso, a verificação
completa e a primeira passagem do monitor conferem a memória restaurada antes
do salto ao entry original.

O CLI remove do arquivo de saída os conteúdos das seções não alocadas, incluindo
`.symtab`, `.strtab`, símbolos de depuração e nomes de seções, e remove a tabela de
section headers. Os program headers e os dados consumidos pelo dynamic linker,
incluindo `.dynsym`, `.dynstr`, hashes, versões e relocations, são preservados.
Os dados mutáveis também permanecem intactos. A remoção acontece antes da
montagem e do cálculo das assinaturas. O arquivo original não é modificado.

O monitor usa `clone(CLONE_VM | CLONE_SIGHAND | CLONE_THREAD)` com pilha própria;
não usa libc/TLS nem altera os handlers da aplicação. Os sinais ordinários são
bloqueados apenas na thread de monitoramento; a máscara original é restaurada no
thread de entrada. O protocolo de início usa futex e só libera o aplicativo depois
da primeira passagem do monitor. A pilha e o compartilhamento seguem a interface
da [syscall clone do Linux](https://man7.org/linux/man-pages/man2/clone.2.html).

A resposta a uma violação é `exit_group(0)`. Envenenamento de estado, resposta
latente e apagamento de contexto criptográfico estão fora do escopo. Permanecem
as inicializações necessárias aos algoritmos e a limpeza dos buffers de strings,
sem promessa de apagamento forense de memória ou de autodestruição do executável.

## Escopo de compatibilidade

Linux x86-64, `ET_EXEC` e PIE/static-PIE com segmentos executáveis legíveis,
imutáveis e sem text relocations. A conversão de `PT_NOTE` exige uma entrada após
o último `PT_LOAD`. Binários anteriores ao formato 5 devem ser protegidos novamente.

Preinitializers e resolvers IFUNC da aplicação acionados pelo dynamic linker
antes de `e_entry` são rejeitados. Bibliotecas que chamam código exportado da
aplicação antes de `e_entry` não são suportadas. Seções de dados somente leitura
que recebam relocations, compartilhem páginas com permissões conflitantes ou
sobreponham metadados necessários ao carregador são rejeitadas. Em arquivos sem
section headers, os segmentos executáveis continuam cifrados, mas `.rodata` não
é identificada por nome. As tabelas de unwind são preservadas.

É necessário disponibilizar `/proc`, `mmap`, `mprotect`, `clone`, futex, relógio,
`getrandom` e as syscalls de inspeção utilizadas. A detecção de debugger cobre
as tarefas do processo original. `fork`/`vfork` não recriam automaticamente o
monitor no filho; `execve` de outro executável também não é coberto. A garantia
de integridade em memória não se estende a bibliotecas compartilhadas, JIT ou aos
dados mutáveis do aplicativo. Inicializadores de bibliotecas executados pelo
dynamic linker antes de `e_entry` continuam anteriores ao bootstrap.

As pausas são de 1–3 segundos, acrescidas do tempo das verificações e do
escalonamento. O RDTSC pode produzir falsos positivos em ambientes extremamente
instrumentados. O relógio civil é rejeitado se regredir entre verificações; não
existe relógio confiável persistente entre execuções. Essas limitações não são
equivalentes a uma garantia de proteção contra um atacante que reescreva todo o
bootstrap, a referência da chave e as verificações.
