# Divergências entre o artigo e a implementação

Este é o resumo vigente do **formato 5**, comparando `artigo.tex` com o código
atual. Decisões antigas e etapas já substituídas permanecem no histórico
[DESVIOS-ARTIGO.md](DESVIOS-ARTIGO.md). Os registros históricos não devem ser
interpretados como uma lista de pendências atuais.

## Divergências e especificações adicionais

| Ponto | Artigo | Implementação atual |
|---|---|---|
| Escopo da ofuscação — VII | A proteção se concentra nas rotinas injetadas; o código original da aplicação não é ofuscado. | O segundo estágio e os dados do ELFheim são cifrados. O formato 5 também cifra o código da aplicação e sua `.rodata`/`.srodata` identificável. É uma ampliação de escopo solicitada pelo desenvolvedor. |
| Símbolos — VII | Remove ou renomeia símbolos das rotinas de segurança. | O assembly injetado já é uma imagem sem tabela de símbolos. Na aplicação, seções não alocadas, símbolos estáticos, strings correspondentes, depuração e section headers são apagados da saída. Símbolos dinâmicos necessários à ABI são preservados. Não há renomeação geral dos símbolos dinâmicos. |
| Ofuscação de fluxo — VII | Descreve transformações sobre os binários de proteção. | Dispatcher, predicados opacos e isca são escritos explicitamente no assembly. O protetor não reconstrói nem reescreve o grafo de controle das funções da aplicação; sua proteção adicional é a cifra e a remoção de metadados. |
| Injeção — IV | Refere-se à adição de uma nova seção. | Acrescenta uma imagem ao arquivo e converte um `PT_NOTE` posterior ao último `PT_LOAD` em segmento RX. Redireciona `e_entry` e preserva o endereço original. No formato 5, a tabela de seções é removida. |
| Inicialização e cifra — VI | O loader recupera `x1` e decifra as rotinas de segurança. | Um bootstrap, incluindo a criptografia necessária à autenticação inicial, fica em claro. Ele decifra e autentica o segundo estágio antes de executá-lo. Esse estágio valida a licença antes de restaurar a aplicação. Portanto, nem todo o código do ELFheim está cifrado. |
| Derivação de chaves — VI | Deriva a chave com `x1` e um prefixo do binário lido por `/proc/self/exe`. | A chave do segundo estágio usa todo o prefixo anterior à imagem anexada, já com a aplicação cifrada. Cada região da aplicação usa `SHA256(x1 || vaddr || filesz || "ELFHAPP5")`, com os inteiros em little-endian. As cifras usam fluxo SHA-256 com contador. O material de derivação está no executável; não é um segredo externo. |
| Self-hashing — VI | Apresenta uma assinatura com XOR entre o binário e `x1` e exclusão circular. | Usa duas assinaturas RSA: uma sobre o arquivo final cifrado e outra sobre as regiões originais restauradas mais a imagem decifrada. `x1` é prefixado ao hash, não aplicado por XOR a todo o arquivo. Os dois slots de assinatura são tratados como zeros durante ambos os cálculos. |
| Chave de integridade — III/VI | Refere-se à chave privada interna do protetor. | Gera um par RSA efêmero por proteção e não serializa sua privada. A pública é fragmentada e seu SHA-256 fica no bootstrap. Isso não estabelece uma raiz de confiança externa contra a substituição do próprio bootstrap e de suas referências. |
| Entrada da licença — IV/V | O fluxo de execução solicita uma licença ao usuário. | `protect` incorpora uma licença fixa ao executável. A distribuição é por licença, sem prompt ou arquivo externo de ativação durante a execução. |
| Metadados e política — V | Inclui versão do produto, hardware binding opcional e flags; o produto vincula a licença ao software esperado. | Serializa `ELFH`, versão de formato 1, usuário, produto, emissão e expiração. Não implementa versão do produto, hardware binding ou flags. Usuário e produto são assinados, mas não comparados com uma identidade de produto esperada embutida separadamente. |
| Assinaturas — II/V | Discute RSA-PSS e Ed25519, com preferência por Ed25519. | Usa RSA-2048 PKCS#1 v1.5 com SHA-256. O validador injetado aceita expoente público ímpar entre 3 e `u32::MAX`. |
| Anti-debug e breakpoints — VI | Descreve auto-ptrace e varredura de `0xCC` em posições conhecidas. | Não mantém `PTRACE_TRACEME`: usa política de dump, inspeção de `TracerPid` das tarefas e RDTSC. Breakpoints nas regiões cobertas são detectados pelo hash criptográfico dos bytes, sem varredura separada por `0xCC`. O limiar temporal é fixo e não calibrado por aplicação. |
| Compatibilidade — I/IV | Apresenta o objetivo em termos gerais de ELF/Unix-like. | Implementa Linux x86-64, ET_EXEC e PIE/static-PIE sob as restrições abaixo. Não é um protetor de qualquer ELF arbitrário. |

As assinaturas e a reconstrução das chaves são verificadas periodicamente, não
somente na entrada. O monitor faz sua primeira verificação antes de liberar a
aplicação e depois repete o ciclo com pausas sorteadas entre 1 e 3 segundos,
acrescidas do custo das verificações e do escalonamento.

A resposta atual é terminação silenciosa com `exit_group(0)`. Envenenamento de
estado, resposta latente, autodestruição e apagamento geral de contexto foram
descartados por decisão de escopo; não são funcionalidades pendentes. A limpeza
dos buffers temporários de strings permanece.

## Restrições do formato 5

- Preserva cabeçalhos, metadados dinâmicos, relocations, TLS, unwind e dados
  mutáveis necessários ao funcionamento. Isso deixa informações analisáveis no
  arquivo; não há promessa de indistinguibilidade entre aplicação e ELFheim.
- Cifra somente bytes existentes no arquivo. A extensão `memsz - filesz`,
  preenchida com zeros pelo kernel, não é cifrada. As páginas são restauradas
  alternando RW para R ou RX, sem criar RWX.
- Sem section headers na entrada, cifra o código, mas não identifica `.rodata`
  por nome nem consegue localizar todas as tabelas estáticas por seção.
- Rejeita preinitializers e resolvers IFUNC da aplicação que o dynamic linker
  executaria antes da decifração. Bibliotecas que chamem a aplicação antes de
  `e_entry` também não são suportadas; essa interação arbitrária não é detectada
  integralmente pelo protetor.
- Rejeita text relocations, relocations sobre regiões cifradas, aliases de bytes
  do arquivo e páginas com permissões conflitantes. Exige um `PT_NOTE` após o
  último `PT_LOAD` para a injeção.
- O monitor não é recriado em filhos por `fork`/`vfork` e não acompanha outro
  programa iniciado por `execve`. Bibliotecas compartilhadas, JIT e dados
  mutáveis não fazem parte da integridade de memória da aplicação.
- O relógio não pode regredir entre verificações, mas não há relógio confiável
  persistente entre execuções. RDTSC pode gerar falsos positivos sob forte
  instrumentação ou condições adversas de escalonamento.
- O código precisa existir em claro na memória depois da restauração. A cifra
  dificulta a análise estática; não impede extração ou remoção integral do DRM
  por um atacante que controle e modifique todo o programa.

O layout e a ordem das assinaturas estão em
[stub/FORMATO.md](stub/FORMATO.md), e o fluxo adicional da aplicação está em
[docs/PROTECAO-APLICACAO.md](docs/PROTECAO-APLICACAO.md). Binários de formatos
anteriores precisam ser protegidos novamente a partir dos originais. Os vídeos
anteriores continuam descrevendo o formato 4.

## Testes reproduzíveis

A suíte [tests/application_protection.rs](tests/application_protection.rs) usa
uma aplicação de teste Rust em
[tests/fixtures/application.rs](tests/fixtures/application.rs). Compila as
variantes, gera chaves e licença temporárias e chama o CLI real. Nenhum arquivo
de aplicação ou chave do desenvolvedor é utilizado. Os arquivos temporários
criados pelos testes são removidos ao final.

| Teste | O que verifica |
|---|---|
| `protects_code_and_metadata_while_preserving_execution` | PIE, ET_EXEC, static-PIE, RELR e exportações dinâmicas; cifra da `.text`/`.rodata`; remoção de símbolos e debug; ausência do marcador fixo; entrada original intacta; mesma saída; construtores, threads e unwinding; resolução de função e variável por `dlsym`; permissões R/RX após a restauração; execução saudável durante ciclos do monitor. |
| `rejects_file_tampering_before_application_start` | Adulterações no código original, `.rodata`, segundo estágio cifrado e cabeçalho da restauração são recusadas antes de iniciar a aplicação. Verifica terminação normal silenciosa, distinguindo-a de crash. |
| `detects_changes_to_restored_read_only_data` | A aplicação inicia, modifica sua `.rodata` restaurada e é encerrada pelo monitor antes de concluir. |
| `rejects_code_that_would_execute_before_decryption` | As aplicações originais com preinitializer ou IFUNC funcionam, mas a proteção é recusada com erro explícito e não gera saída. |
| `rejects_invalid_section_metadata_without_panicking` | Cabeçalhos de seções fora do arquivo, tamanho de entrada inválido e índice de nomes inválido geram erro, sem panic nem arquivo protegido parcial. |

Execução em Linux x86-64:

```sh
cargo test --offline --test application_protection -- --test-threads=1
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo build --release --offline
```

Resultado desta atualização: **5 testes aprovados, 0 reprovados e 0 ignorados**.
A formatação, o Clippy estrito em todos os alvos e o build release também
concluíram com sucesso. A suíte levou aproximadamente 100 segundos neste
ambiente; esse tempo inclui geração de chaves e compilação das fixtures e não
representa um benchmark do runtime protegido.

Os testes exigem `rustc`, o toolchain GNU utilizado pelo build, suporte de CRT
para a variante static-PIE, linker com RELR e `/proc`/syscalls utilizados pelo
runtime. O modo offline exige as dependências Rust já disponíveis localmente.
Cada subprocesso tem limite de execução, para que uma regressão não deixe o
ensaio esperando indefinidamente.

Os ensaios temporários anteriores também verificaram executáveis de sistema
(`true` e `printf`) e um layout com cabeçalhos/código no mesmo segmento e BSS.
Esses casos manuais são distintos da suíte reproduzível acima. A suíte não é
uma avaliação de resistência à remoção completa do DRM, nem substitui testes
sob GDB/ptrace e benchmarks, que continuam fora desta validação.
