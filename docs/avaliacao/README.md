# Avaliação funcional e de desempenho

O protocolo adotado no artigo é uma avaliação exploratória: cinco testes
funcionais e uma aplicação Rust em três cenários de desempenho. Cada cenário
é executado cinco vezes no original e cinco vezes no protegido, totalizando
30 execuções medidas. Não há aquecimentos adicionais.

## Reproduzir

```sh
cargo test --offline --release --test application_protection -- --test-threads=1
ELFHEIM_PERFORMANCE_OUTPUT=/tmp/elfheim-avaliacao-simples cargo test --offline --release --test performance_evaluation -- --ignored --test-threads=1 --nocapture
cargo run --offline --release --example performance_summary -- /tmp/elfheim-avaliacao-simples
```

O diretório de saída deve estar vazio. São necessários Linux x86-64, Rust e GNU
binutils; a suíte funcional também utiliza suporte de linkedição static-PIE.
O teste de desempenho é ignorado por padrão e deve ser invocado explicitamente.
As chaves e os executáveis temporários são removidos ao término do ensaio.

## Cenários

| Cenário | Atividade | Comparação principal |
|---|---|---|
| Inicialização | Emitir um marcador ao entrar na aplicação | Tempo até o coletor receber o marcador |
| CPU | Executar 80 milhões de atualizações aritméticas | Tempo total de execução |
| Execução prolongada | Aguardar seis segundos com o processo ativo | CPU total durante a inicialização e o acompanhamento |

Os pares são executados sequencialmente e sua ordem é alternada. Os marcadores
de início e conclusão devem estar presentes e os resultados determinísticos
precisam coincidir. A mesma aplicação otimizada é utilizada nos três cenários,
compilada como PIE. A suíte funcional existente verifica separadamente outros
formatos e casos de adulteração.

## Métricas e limites

O artigo apresenta medianas das cinco repetições e compara o tamanho dos
arquivos. Os tempos de início incluem carregamento, verificações iniciais e
comunicação pelo pipe. O consumo de CPU obtido por `wait4` soma usuário e
sistema de todas as threads, incluindo a inicialização; não isola o custo de
uma verificação periódica. A duração interna da carga e o máximo de memória
residente são conservados como registros auxiliares.

O resumo em CSV também oferece mínimo, máximo, quartis e diferenças pareadas,
mas esses detalhes não são exigidos para interpretar a avaliação do artigo.
Os resultados são observações locais, sem teste de significância ou pretensão
de generalizar para qualquer aplicação. Frequência, cache e carga externa não
foram isolados. Outras máquinas, mais aplicações e ensaios sob depurador são
possibilidades de aprofundamento, não parte do protocolo adotado.

## Resultados

- [RESULTADOS.md](RESULTADOS.md): resultados do protocolo simplificado.
- `desempenho-simples/`: amostras, resumo, tamanhos, ambiente e hashes da execução
  utilizada no artigo. Os arquivos não contêm as chaves privadas do ensaio.
- `desempenho/`: dados preservados do ensaio amplo anterior. Não são utilizados
  nos resultados de desempenho da versão atual do artigo.
