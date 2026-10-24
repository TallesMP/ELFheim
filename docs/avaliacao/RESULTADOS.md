# Resultados da avaliação simplificada

O protocolo utilizado no artigo reúne cinco testes funcionais e três cenários de desempenho, cada um executado cinco vezes no original e cinco no protegido: **30 execuções medidas**, sem aquecimentos adicionais.

Os cinco testes funcionais passaram (5 aprovados, 0 reprovados, 0 ignorados; 12,05 s). O ensaio de desempenho também passou e levou 63,70 s, sobretudo pela espera de seis segundos em dez processos.

## Desempenho

Medianas em milissegundos:

| Cenário e medida | Original | Protegido |
|---|---:|---:|
| Inicialização: tempo até o marcador | 0,86 | 40,24 |
| CPU: tempo total | 256,90 | 292,17 |
| Espera de seis segundos: CPU consumida | 1,17 | 72,91 |

O original ocupa 458128 bytes e o protegido, 475136 bytes: aumento de 17008 bytes (3,71%). A aplicação foi compilada como PIE, otimizada e sem informações de depuração.

## Ambiente e interpretação

AMD Ryzen 5 2600, 12 CPUs lógicas, aproximadamente 31 GiB de RAM, Linux 7.2.14, Rust 1.99.1 e OpenSSL 3.6.5. A ordem original/protegido foi alternada entre pares. Os marcadores de conclusão foram observados e os resultados determinísticos coincidiram.

O início inclui comunicação pelo pipe; a CPU no caso prolongado inclui inicialização e monitoramento. Os valores não isolam uma passagem do monitor. São observações locais exploratórias, sem teste de significância nem generalização a outras aplicações. A execução ocorreu em uma estação de uso geral, sem isolamento de frequência ou carga externa.

## Reprodução

O [protocolo](README.md) descreve os comandos. Os arquivos em `desempenho-simples/` contêm as 30 amostras, estatísticas, ambiente e hashes do coletor, fixture e executável. Os registros auxiliares de CPU e memória são conservados nos dados, sem ampliar a análise do artigo.

Os dados amplos anteriores em `desempenho/` foram preservados como histórico e não são usados nos resultados de desempenho atuais.
