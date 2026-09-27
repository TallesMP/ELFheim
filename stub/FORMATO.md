# Runtime ELFheim — formato 4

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
| 8 | 8 | `ELFHRUN4` |
| 16 | 8 | Tamanho total da imagem, múltiplo de 4096 |
| 24 | 8 | Endereço virtual da imagem no ELF |
| 32 | 8 | Entry original do ELF |
| 40 | 8 | Início do estágio cifrado, definido pelo linker |
| 48 | 8 | Início do payload, definido pelo linker |
| 56 | 8 | Tamanho final do arquivo |
| 64 | 8 | Offset da imagem no arquivo |
| 72 | 8 | Número de segmentos executáveis originais |
| 80 | 8 | Offset da tabela desses segmentos |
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
| 720 | variável | Bootstrap e criptografia necessária ao bootstrap |

## Payload e chaves

Cada registro de segmento tem 24 bytes: `vaddr`, `memsz`, `offset_no_arquivo`.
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

## Autenticação e permissões

`K = SHA256(x1 || SHA256(arquivo[0..offset_injetado]))`. A região desde o início do
estágio cifrado, indicado pelo campo no offset 40 do cabeçalho, até o fim da imagem
recebe XOR com blocos `SHA256(K || contador_u64_le)`.
O contador começa em zero. A assinatura de disco cobre o ciphertext e todos os
demais bytes do arquivo, exceto os slots das duas assinaturas, tratados como zeros.
A assinatura de memória cobre os segmentos executáveis originais concatenados,
depois a imagem decifrada inteira com os mesmos slots zerados. Ambos os hashes
recebem `x1` como prefixo e usam RSA PKCS#1 v1.5 com DigestInfo SHA-256.

O segmento anexado ao ELF é RX. O bootstrap faz uma cópia anônima RW, decifra nela,
autentica a imagem e só então muda essa cópia para RX. O bootstrap e suas funções
criptográficas precisam permanecer em claro para que o código autenticador não
seja executado antes de ser autenticado pelo estágio anterior. O estágio cifrado
contém o validador de licença, o monitor e a lógica de verificação periódica.

O monitor usa `clone(CLONE_VM | CLONE_SIGHAND | CLONE_THREAD)` com pilha própria;
não usa libc/TLS nem altera os handlers da aplicação. Os sinais ordinários são
bloqueados apenas na thread de monitoramento; a máscara original é restaurada no
thread de entrada. O protocolo de início usa futex e só libera o aplicativo depois
da primeira passagem do monitor. A pilha e o compartilhamento seguem a interface
da [syscall clone do Linux](https://man7.org/linux/man-pages/man2/clone.2.html).

## Escopo de compatibilidade

Linux x86-64, `ET_EXEC` e PIE/static-PIE com segmentos executáveis legíveis,
imutáveis e sem text relocations. A conversão de `PT_NOTE` exige uma entrada após
o último `PT_LOAD`. Binários anteriores ao formato 4 devem ser protegidos novamente.

É necessário disponibilizar `/proc`, `mmap`, `mprotect`, `clone`, futex, relógio,
`getrandom` e as syscalls de inspeção utilizadas. A detecção de debugger cobre
as tarefas do processo original. `fork`/`vfork` não recriam automaticamente o
monitor no filho; `execve` de outro executável também não é coberto. A garantia
de integridade em memória não se estende a bibliotecas compartilhadas, JIT ou aos
dados mutáveis do aplicativo. Inicializadores executados pelo dynamic linker
antes de `e_entry` continuam anteriores ao bootstrap.

As pausas são de 1–3 segundos, acrescidas do tempo das verificações e do
escalonamento. O RDTSC pode produzir falsos positivos em ambientes extremamente
instrumentados. O relógio civil é rejeitado se regredir entre verificações; não
existe relógio confiável persistente entre execuções. Essas limitações não são
equivalentes a uma garantia de proteção contra um atacante que reescreva todo o
bootstrap, a referência da chave e as verificações.
